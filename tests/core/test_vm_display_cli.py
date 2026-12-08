"""User-facing text of the disposable-VM (Windows Sandbox) feature.

Covered:

* ``adapt.core.vm.display`` - the "Disposable VM" rows shown by the HTML report, the GUI and the CLI
  (``vm_rows``, ``_seconds``, ``_size``, ``needs_attention``, ``analysis_host_text``);
* the VM parts of ``adapt.cli`` - ``analyze --vm/--no-vm``, the internal ``guest`` sub-command and its
  dispatch to ``run_guest``, ``_vm_result_line``, ``_vm_decision_lines``, ``_vm_summary_lines``,
  ``_ProgressPrinter`` (VM progress throttling), the analyze banner / physical-host prompt and the
  VM summary of ``tools`` and ``env``;
* the VM-related helpers of ``adapt.plugins.rules._common`` (``is_staging_path``,
  ``mentions_analysis_path``, ``private_markers``, ``contains_private``) that keep guest folders and the
  analyst's user/host names out of generated rules.

Nothing here starts Windows Sandbox or PowerShell: ``adapt.core.vm.decide`` / ``availability_summary``
are patched (``get_provider`` is patched to fail loudly as a safety net), the analysis pipeline is a fake,
and console output is captured by patching ``adapt.cli._print``.

    python -m unittest tests.core.test_vm_display_cli -v
"""

from __future__ import annotations

import contextlib
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import adapt.cli as cli  # noqa: E402
import adapt.plugins.rules._common as C  # noqa: E402
from adapt import APP_FULL_NAME, __version__  # noqa: E402
from adapt.core import vm as vm_pkg  # noqa: E402
from adapt.core.config import Config  # noqa: E402
from adapt.core.environment import EnvironmentInfo  # noqa: E402
from adapt.core.events import EV_PROGRESS, EV_SAMPLE_FINISHED, EV_SAMPLE_STARTED, CancelToken  # noqa: E402
from adapt.core.models import AnalysisReport, Sample  # noqa: E402
from adapt.core.vm import VMDecision  # noqa: E402
from adapt.core.vm import display  # noqa: E402

PROVIDER = SimpleNamespace(name="fake_vm", title="Fake Sandbox")

SYSMON_MSG = "Sysmon installed in the VM (adapt_sysmon_config.xml)"
DEFENDER_MSG = "real-time protection disabled in the VM"

#: ``report.dynamic['vm']`` as the runner writes it after a successful run (runner.VMRunner._import)
FULL_INFO = {
    "provider": "windows_sandbox", "title": "Windows Sandbox", "mode": "auto", "networking": False,
    "memory_mb": 4096, "guest_dirs": [r"C:\ADAPT_In", r"C:\ADAPT_Out"],
    "state": "done", "ok": True, "message": "", "boot_seconds": 42.0, "run_seconds": 65.0, "stopped": True,
    "sysmon": {"installed": True, "message": SYSMON_MSG},
    "defender": {"requested": True, "message": DEFENDER_MSG},
    "guest": {"environment": {"hostname": "SANDBOX-7F3A"}, "summary": {}, "exit_reason": "timeout",
              "duration_seconds": 61.2},
    "guest_tools": {"tshark": True},
    "imported": {"files_copied": 12, "bytes_copied": 3670016, "files_renamed": 0, "files_neutralised": 2,
                 "skipped": [{"path": "a.bin", "reason": "too large"}, {"path": "b.lnk", "reason": "link"},
                             {"path": "c", "reason": "unsafe name"}],
                 "paths_cleared": 1, "items_dropped": 0},
}

FULL_ROWS = [
    ("Provider", "Windows Sandbox"),
    ("Mode", "auto (disposable VM when available)"),
    ("Result", "completed"),
    ("Networking", "off (no network access)"),
    ("Memory", "4096 MB"),
    ("Start-up time", "42.0 s"),
    ("Time in the VM", "1 min 5 s"),
    ("Sysmon in the VM", SYSMON_MSG),
    ("Defender in the VM", DEFENDER_MSG),
    ("Results imported", "12 file(s), 3.5 MB; 2 saved with an .infected extension; 3 skipped; "
                         "1 unsafe path(s) removed"),
    ("VM discarded", "yes"),
]

#: the record the pipeline writes when ``vm.mode = always`` / ``--vm`` and the VM cannot be used
UNAVAILABLE_INFO = {"provider": "windows_sandbox", "title": "Windows Sandbox", "mode": "always",
                    "state": "unavailable", "ok": False, "message": "Windows Sandbox is not enabled",
                    "hint": "Enable 'Windows Sandbox' in 'Turn Windows features on or off'", "imported": None}

#: a VM that never finished booting (networking was on, the window was left open)
FAILED_BOOT_INFO = {"provider": "windows_sandbox", "title": "Windows Sandbox", "mode": "auto", "networking": True,
                    "memory_mb": 4096, "state": "boot_timeout", "ok": False,
                    "message": "the VM did not start within 240 s", "boot_seconds": 240.3, "run_seconds": 0,
                    "stopped": False, "sysmon": {}, "defender": {}, "imported": None,
                    "hint": "Close other Windows Sandbox windows and try again"}


def rows_dict(info) -> dict:
    return dict(display.vm_rows(info))


def labels(info) -> list:
    return [k for k, _ in display.vm_rows(info)]


def make_report(dynamic=None, **fields) -> AnalysisReport:
    report = AnalysisReport(sample=Sample(path=r"C:\samples\sample.exe", name="sample.exe"))
    report.dynamic = dict(dynamic or {})
    for key, value in fields.items():
        setattr(report, key, value)
    return report


def host_env(**kw) -> EnvironmentInfo:
    data = {"hostname": "ANALYST-WS01", "username": "analyst", "os_name": "Windows"}
    data.update(kw)
    return EnvironmentInfo(**data)


def temp_dir(test: unittest.TestCase) -> Path:
    path = Path(tempfile.mkdtemp(prefix="adapt_vmcli_"))
    test.addCleanup(shutil.rmtree, path, True)
    return path


def make_config(test: unittest.TestCase) -> Config:
    return Config(user_file=temp_dir(test) / "user_config.yaml")


class Capture:
    """Replacement for ``adapt.cli._print``."""

    def __init__(self):
        self.lines: list[str] = []

    def __call__(self, text: str = "") -> None:
        self.lines.append(text)


class Clock:
    """Replacement for the ``time`` module used by ``adapt.cli`` (only ``time.time()`` is used)."""

    def __init__(self, start: float = 1000.0):
        self.now = start

    def time(self) -> float:
        return self.now


# ======================================================================
# adapt.core.vm.display
# ======================================================================


class VMRowsTests(unittest.TestCase):
    def test_no_vm_info_gives_no_rows(self):
        for value in (None, {}, [], "", "windows_sandbox", 42, ["provider", "x"]):
            with self.subTest(value=value):
                self.assertEqual(display.vm_rows(value), [])

    def test_successful_run_rows_exact(self):
        self.assertEqual(display.vm_rows(FULL_INFO), FULL_ROWS)

    def test_internal_keys_are_not_displayed(self):
        text = repr(display.vm_rows(FULL_INFO))
        for hidden in ("ADAPT_In", "SANDBOX-7F3A", "guest_tools", "tshark", "61.2", "windows_sandbox"):
            self.assertNotIn(hidden, text)

    def test_all_values_are_strings(self):
        for info in (FULL_INFO, UNAVAILABLE_INFO, FAILED_BOOT_INFO):
            for key, value in display.vm_rows(info):
                self.assertIsInstance(key, str)
                self.assertIsInstance(value, str)
                self.assertNotEqual(value, "")

    def test_mode_texts(self):
        cases = {"auto": "auto (disposable VM when available)", "always": "always (disposable VM only)",
                 "never": "never (this machine)", "turbo": "turbo"}
        for mode, text in cases.items():
            with self.subTest(mode=mode):
                self.assertEqual(rows_dict({"state": "done", "ok": True, "mode": mode})["Mode"], text)
        self.assertEqual(display.MODE_TEXT["always"], "always (disposable VM only)")

    def test_missing_mode_row_is_dropped(self):
        self.assertNotIn("Mode", labels({"state": "done", "ok": True}))
        self.assertNotIn("Mode", labels({"state": "done", "ok": True, "mode": None}))

    def test_provider_title_fallbacks(self):
        self.assertEqual(rows_dict({"provider": "fake_vm", "ok": True})["Provider"], "fake_vm")
        self.assertEqual(rows_dict({"title": "", "provider": "fake_vm", "ok": True})["Provider"], "fake_vm")
        self.assertEqual(rows_dict({"ok": True})["Provider"], "disposable VM")
        self.assertEqual(rows_dict({"title": "Fake Sandbox", "provider": "fake_vm"})["Provider"], "Fake Sandbox")

    # ------------------------------------------------------------ result
    def test_unavailable_result_with_message(self):
        self.assertEqual(rows_dict(UNAVAILABLE_INFO)["Result"], "not used: Windows Sandbox is not enabled")

    def test_unavailable_result_without_message(self):
        self.assertEqual(rows_dict({"state": "unavailable"})["Result"], "not used (not available)")
        self.assertEqual(rows_dict({"state": "unavailable", "ok": True})["Result"], "not used (not available)")

    def test_unavailable_record_from_pipeline_exact(self):
        self.assertEqual(display.vm_rows(UNAVAILABLE_INFO), [
            ("Provider", "Windows Sandbox"),
            ("Mode", "always (disposable VM only)"),
            ("Result", "not used: Windows Sandbox is not enabled"),
            ("How to fix", "Enable 'Windows Sandbox' in 'Turn Windows features on or off'"),
        ])

    def test_unavailable_hides_run_details(self):
        info = dict(FULL_INFO, state="unavailable", ok=False, message="not enabled", networking=True)
        got = labels(info)
        for hidden in ("Networking", "Memory", "Start-up time", "Time in the VM", "VM discarded"):
            self.assertNotIn(hidden, got)
        self.assertNotIn("Results imported", labels(dict(UNAVAILABLE_INFO, imported=None)))

    def test_completed_result_variants(self):
        self.assertEqual(rows_dict({"state": "done", "ok": True, "message": "all good"})["Result"], "completed")
        self.assertEqual(rows_dict({"state": "", "ok": True, "message": "all good"})["Result"], "completed")
        self.assertEqual(rows_dict({"ok": True, "message": "all good"})["Result"], "completed")
        self.assertEqual(rows_dict({"state": "timeout", "ok": True, "message": "stopped at the time limit"})
                         ["Result"], "completed - stopped at the time limit")
        self.assertEqual(rows_dict({"state": "timeout", "ok": True})["Result"], "completed")

    def test_failed_result_variants(self):
        self.assertEqual(rows_dict({"state": "boot_timeout", "ok": False, "message": "no heartbeat"})["Result"],
                         "failed (boot_timeout): no heartbeat")
        self.assertEqual(rows_dict({"state": "crashed"})["Result"], "failed (crashed)")
        self.assertEqual(rows_dict({"ok": False, "message": "boom"})["Result"], "failed (error): boom")
        self.assertEqual(rows_dict({"provider": "fake_vm"})["Result"], "failed (error)")

    def test_import_failure_after_a_finished_run(self):
        # runner._import: state stays "done", ok becomes False and imported None
        info = dict(FULL_INFO, ok=False, message="import failed: guest report is not valid JSON", imported=None)
        rows = rows_dict(info)
        self.assertEqual(rows["Result"], "failed (done): import failed: guest report is not valid JSON")
        self.assertEqual(rows["Results imported"], "none")

    # ------------------------------------------------------- networking
    def test_networking_rows(self):
        self.assertEqual(rows_dict({"ok": True, "networking": True})["Networking"],
                         "ON - the sample had internet access")
        self.assertEqual(rows_dict({"ok": True, "networking": False})["Networking"], "off (no network access)")
        self.assertEqual(rows_dict({"ok": True})["Networking"], "off (no network access)")

    # ----------------------------------------------------------- memory
    def test_memory_row(self):
        self.assertEqual(rows_dict({"ok": True, "memory_mb": 2048})["Memory"], "2048 MB")
        self.assertEqual(rows_dict({"ok": True, "memory_mb": "2048"})["Memory"], "2048 MB")
        self.assertEqual(rows_dict({"ok": True, "memory_mb": 4096.7})["Memory"], "4096 MB")
        for value in (0, None, "", "lots", [], {}):
            with self.subTest(value=value):
                self.assertNotIn("Memory", rows_dict({"ok": True, "memory_mb": value}))

    # ---------------------------------------------------------- seconds
    def test_seconds_formatting(self):
        cases = [(0, ""), (5.25, "5.2 s"), (59.9, "59.9 s"), (60, "1 min 0 s"), (125, "2 min 5 s"),
                 (240.3, "4 min 0 s"), (3600, "60 min 0 s"), (0.04, "0.0 s"), ("12.5", "12.5 s"),
                 (-3, ""), (None, ""), ("abc", ""), ([], "")]
        for value, text in cases:
            with self.subTest(value=value):
                self.assertEqual(display._seconds(value), text)

    def test_time_rows(self):
        rows = rows_dict({"ok": True, "boot_seconds": 5.25, "run_seconds": 125})
        self.assertEqual(rows["Start-up time"], "5.2 s")
        self.assertEqual(rows["Time in the VM"], "2 min 5 s")
        rows = rows_dict({"ok": True, "boot_seconds": 0, "run_seconds": None})
        self.assertNotIn("Start-up time", rows)
        self.assertNotIn("Time in the VM", rows)

    # ---------------------------------------------------- sysmon/defender
    def test_sysmon_row(self):
        self.assertEqual(rows_dict({"ok": True, "sysmon": {"installed": True, "message": "ok, v15"}})
                         ["Sysmon in the VM"], "ok, v15")
        self.assertEqual(rows_dict({"ok": True, "sysmon": {"installed": True}})["Sysmon in the VM"], "installed")
        self.assertNotIn("Sysmon in the VM", rows_dict({"ok": True, "sysmon": {"installed": False}}))
        for value in ({}, None, "installed", ["x"]):
            with self.subTest(value=value):
                self.assertNotIn("Sysmon in the VM", rows_dict({"ok": True, "sysmon": value}))

    def test_defender_row(self):
        self.assertEqual(rows_dict({"ok": True, "defender": {"requested": True, "message": DEFENDER_MSG}})
                         ["Defender in the VM"], DEFENDER_MSG)
        self.assertEqual(rows_dict({"ok": True, "defender": {"requested": False, "message": "ignored"}})
                         ["Defender in the VM"], "left on (vm.disable_guest_defender is off)")
        self.assertNotIn("Defender in the VM", rows_dict({"ok": True, "defender": {"requested": True}}))
        for value in ({}, None, "off"):
            with self.subTest(value=value):
                self.assertNotIn("Defender in the VM", rows_dict({"ok": True, "defender": value}))

    def test_sysmon_and_defender_shown_even_when_vm_was_not_used(self):
        info = dict(UNAVAILABLE_INFO, sysmon={"installed": True}, defender={"requested": False})
        rows = rows_dict(info)
        self.assertEqual(rows["Sysmon in the VM"], "installed")
        self.assertEqual(rows["Defender in the VM"], "left on (vm.disable_guest_defender is off)")

    # ------------------------------------------------- results imported
    def test_results_imported_minimal(self):
        self.assertEqual(rows_dict({"ok": True, "imported": {"files_copied": 1, "bytes_copied": 512}})
                         ["Results imported"], "1 file(s), 512 B")
        self.assertEqual(rows_dict({"ok": True, "imported": {"files_copied": 3, "bytes_copied": 2048}})
                         ["Results imported"], "3 file(s), 2.0 KB")
        self.assertEqual(rows_dict({"ok": True, "imported": {}})["Results imported"], "0 file(s), 0 B")

    def test_results_imported_zero_parts_omitted(self):
        stats = {"files_copied": 4, "bytes_copied": 1536, "files_neutralised": 0, "skipped": [],
                 "paths_cleared": 0}
        self.assertEqual(rows_dict({"ok": True, "imported": stats})["Results imported"], "4 file(s), 1.5 KB")

    def test_results_imported_singular_counts_keep_the_s_form(self):
        stats = {"files_copied": 1, "bytes_copied": 10, "files_neutralised": 1, "skipped": [{"path": "x"}],
                 "paths_cleared": 1}
        self.assertEqual(rows_dict({"ok": True, "imported": stats})["Results imported"],
                         "1 file(s), 10 B; 1 saved with an .infected extension; 1 skipped; "
                         "1 unsafe path(s) removed")

    def test_results_imported_skipped_must_be_a_list(self):
        stats = {"files_copied": 2, "bytes_copied": 0, "skipped": 7}
        self.assertEqual(rows_dict({"ok": True, "imported": stats})["Results imported"], "2 file(s), 0 B")

    def test_results_imported_none(self):
        self.assertEqual(rows_dict({"ok": False, "state": "error", "imported": None})["Results imported"], "none")
        self.assertNotIn("Results imported", rows_dict({"ok": True}))
        self.assertNotIn("Results imported", rows_dict({"state": "unavailable", "imported": None}))

    def test_results_imported_does_not_count_the_truncation_marker_as_a_file(self):
        # Regression: GuestImporter.run() (importer.py) caps the list at 200 entries plus one
        # {"path": "...", "reason": "more skipped"} marker. display.py used to count the marker as a file, so
        # any number of skipped files above 200 was shown as "201 skipped". Now it reads "200+ skipped".
        skipped = [{"path": f"f{i}.bin", "reason": "too large"} for i in range(500)]
        capped = skipped[:200] + [{"path": "...", "reason": "more skipped"}]  # exactly what the importer stores
        stats = {"files_copied": 5, "bytes_copied": 2048, "skipped": capped}
        value = rows_dict({"ok": True, "imported": stats})["Results imported"]
        self.assertNotIn("201 skipped", value)
        self.assertIn("200", value)

    def test_size_formatting(self):
        cases = [(0, "0 B"), (512, "512 B"), (1023, "1023 B"), (1024, "1.0 KB"), (1536, "1.5 KB"),
                 (3670016, "3.5 MB"), (1024 ** 3, "1.0 GB"), (2 * 1024 ** 4, "2.0 TB"), (None, "0 B"),
                 ("2048", "2.0 KB"), ("junk", "0 B")]
        for value, text in cases:
            with self.subTest(value=value):
                self.assertEqual(display._size(value), text)

    # ------------------------------------------------------ discarded/hint
    def test_vm_discarded_row(self):
        self.assertEqual(rows_dict({"ok": True, "stopped": True})["VM discarded"], "yes")
        self.assertEqual(rows_dict({"ok": True, "stopped": False})["VM discarded"],
                         "NO - make sure the Windows Sandbox window was closed")
        self.assertNotIn("VM discarded", rows_dict({"ok": True}))
        self.assertNotIn("VM discarded", rows_dict({"state": "unavailable", "stopped": False}))

    def test_hint_row(self):
        self.assertEqual(rows_dict(FAILED_BOOT_INFO)["How to fix"], "Close other Windows Sandbox windows and try again")
        self.assertNotIn("How to fix", rows_dict({"ok": True, "hint": ""}))
        self.assertEqual(labels(FAILED_BOOT_INFO)[-1], "How to fix")

    def test_failed_boot_rows_exact(self):
        self.assertEqual(display.vm_rows(FAILED_BOOT_INFO), [
            ("Provider", "Windows Sandbox"),
            ("Mode", "auto (disposable VM when available)"),
            ("Result", "failed (boot_timeout): the VM did not start within 240 s"),
            ("Networking", "ON - the sample had internet access"),
            ("Memory", "4096 MB"),
            ("Start-up time", "4 min 0 s"),
            ("Results imported", "none"),
            ("VM discarded", "NO - make sure the Windows Sandbox window was closed"),
            ("How to fix", "Close other Windows Sandbox windows and try again"),
        ])

    # ------------------------------------------------------- untrusted data
    def test_untrusted_text_is_flattened_and_truncated(self):
        info = {"title": "Evil\nSandbox " + "T" * 200, "state": "bad\r\nstate " + "S" * 100,
                "message": "line1\nline2\t" + "M" * 1000, "ok": False,
                "hint": "do\nthis " + "H" * 900, "sysmon": {"message": "x\ny " + "Y" * 400},
                "defender": {"requested": True, "message": "d\nd " + "D" * 400}}
        rows = rows_dict(info)
        self.assertLessEqual(len(rows["Provider"]), 80)
        self.assertTrue(rows["Provider"].startswith("Evil Sandbox TTT"))
        self.assertTrue(rows["Provider"].endswith("..."))
        self.assertTrue(rows["Result"].startswith("failed (bad state SSS"))
        self.assertIn("): line1 line2 MMM", rows["Result"])
        self.assertLessEqual(len(rows["Sysmon in the VM"]), 200)
        self.assertLessEqual(len(rows["Defender in the VM"]), 200)
        self.assertLessEqual(len(rows["How to fix"]), 500)
        for key, value in rows.items():
            if key != "Mode":
                self.assertNotIn("\n", value, key)
                self.assertNotIn("\r", value, key)
                self.assertNotIn("\t", value, key)

    def test_long_message_is_cut_to_500_characters(self):
        value = rows_dict({"ok": False, "message": "M" * 2000})["Result"]
        self.assertEqual(value, "failed (error): " + "M" * 497 + "...")

    def test_hostile_types_do_not_crash(self):
        info = {"title": ["x"], "provider": {"a": 1}, "state": 5, "message": {"m": 1}, "ok": "yes",
                "mode": 3, "networking": "no", "memory_mb": "4 GB", "boot_seconds": "soon", "run_seconds": [1],
                "stopped": "maybe", "sysmon": [], "defender": "x", "hint": 7,
                "imported": {"files_copied": "many", "bytes_copied": None, "files_neutralised": "x",
                             "skipped": "all", "paths_cleared": {}}}
        rows = rows_dict(info)
        self.assertEqual(rows["Provider"], "['x']")
        self.assertEqual(rows["Result"], "completed - {'m': 1}")
        self.assertEqual(rows["Mode"], "3")
        self.assertEqual(rows["Networking"], "ON - the sample had internet access")  # any truthy value
        self.assertEqual(rows["Results imported"], "0 file(s), 0 B")
        self.assertEqual(rows["How to fix"], "7")

    def test_non_finite_numbers_do_not_crash(self):
        # Regression: display._num() used to let float('inf') / float('nan') through, and the int()/round()
        # calls for memory, durations and import counts then raised OverflowError / ValueError. json.loads()
        # accepts Infinity, NaN and 1e999, so a corrupted or crafted report.json broke the GUI report view,
        # the HTML report and the CLI 'vm:' line. Non-finite numbers are now treated as 0.
        loaded = json.loads('{"state": "done", "ok": true, "memory_mb": 1e999}')
        cases = [loaded,
                 {"state": "done", "ok": True, "boot_seconds": float("nan")},
                 {"state": "done", "ok": True, "run_seconds": "inf"},
                 {"state": "done", "ok": True, "memory_mb": float("nan")},
                 {"state": "done", "ok": True, "imported": {"files_copied": float("inf"), "bytes_copied": 1}},
                 {"state": "done", "ok": True, "imported": {"files_copied": 1, "paths_cleared": "inf"}}]
        for info in cases:
            with self.subTest(info=info):
                rows = rows_dict(info)
                self.assertEqual(rows["Result"], "completed")


class NeedsAttentionTests(unittest.TestCase):
    def test_table(self):
        cases = [
            ("Result", "failed (boot_timeout): no heartbeat", True),
            ("Result", "not used: Windows Sandbox is not enabled", True),
            ("Result", "not used (not available)", True),
            ("Result", "completed", False),
            ("Result", "completed - stopped at the time limit", False),
            ("Networking", "ON - the sample had internet access", True),
            ("Networking", "off (no network access)", False),
            ("Networking", "ON", False),
            ("VM discarded", "NO - make sure the Windows Sandbox window was closed", True),
            ("VM discarded", "yes", False),
            ("Provider", "failed provider", False),
            ("How to fix", "NO - do this", False),
            ("Defender in the VM", "ON - real-time protection", False),
            ("Result", "Failed (error)", False),
        ]
        for key, value, expected in cases:
            with self.subTest(key=key, value=value):
                self.assertIs(display.needs_attention(key, value), expected)

    def test_highlighted_rows_of_real_records(self):
        self.assertEqual({k for k, v in display.vm_rows(FAILED_BOOT_INFO) if display.needs_attention(k, v)},
                         {"Result", "Networking", "VM discarded"})
        self.assertEqual([k for k, v in display.vm_rows(FULL_INFO) if display.needs_attention(k, v)], [])
        self.assertEqual([k for k, v in display.vm_rows(UNAVAILABLE_INFO) if display.needs_attention(k, v)],
                         ["Result"])


class AnalysisHostTextTests(unittest.TestCase):
    def test_physical_host(self):
        meta = {"analysis_host": {"hostname": "ANALYST-WS01", "is_vm": False}}
        self.assertEqual(display.analysis_host_text(meta), "ANALYST-WS01 (physical host)")

    def test_virtual_machine(self):
        meta = {"analysis_host": {"hostname": "LAB-VM", "is_vm": True, "vm_type": "VMware"}}
        self.assertEqual(display.analysis_host_text(meta), "LAB-VM (virtual machine (VMware))")
        meta = {"analysis_host": {"hostname": "LAB-VM", "is_vm": True, "vm_type": ""}}
        self.assertEqual(display.analysis_host_text(meta), "LAB-VM (virtual machine (unknown))")

    def test_without_hostname(self):
        self.assertEqual(display.analysis_host_text({"analysis_host": {"is_vm": False}}), "physical host")

    def test_from_a_real_environment_dict(self):
        self.assertEqual(display.analysis_host_text({"analysis_host": host_env().to_dict()}),
                         "ANALYST-WS01 (physical host)")

    def test_no_analysis_host(self):
        for meta in (None, {}, {"host": {"hostname": "SANDBOX-7F3A"}}, {"analysis_host": {}},
                     {"analysis_host": "ANALYST-WS01"}, "meta", []):
            with self.subTest(meta=meta):
                self.assertEqual(display.analysis_host_text(meta), "")

    def test_untrusted_hostname_is_flattened(self):
        meta = {"analysis_host": {"hostname": "EVIL\nHOST " + "X" * 200, "is_vm": True, "vm_type": "a\nb"}}
        text = display.analysis_host_text(meta)
        self.assertNotIn("\n", text)
        self.assertTrue(text.startswith("EVIL HOST XXX"))
        self.assertTrue(text.endswith("... (virtual machine (a b))"))


# ======================================================================
# adapt.cli: one-line summaries
# ======================================================================


class VMResultLineTests(unittest.TestCase):
    def test_no_vm_involved(self):
        self.assertEqual(cli._vm_result_line(make_report()), "")
        self.assertEqual(cli._vm_result_line(make_report({"execution": {"skipped": True}})), "")
        self.assertEqual(cli._vm_result_line(make_report({"vm": {}})), "")
        self.assertEqual(cli._vm_result_line(make_report({"vm": "windows_sandbox"})), "")
        self.assertEqual(cli._vm_result_line(SimpleNamespace(dynamic="junk")), "")
        self.assertEqual(cli._vm_result_line(SimpleNamespace(dynamic=None)), "")
        self.assertEqual(cli._vm_result_line(object()), "")

    def test_vm_not_used(self):
        self.assertEqual(cli._vm_result_line(make_report({"vm": UNAVAILABLE_INFO})),
                         "Windows Sandbox: not used: Windows Sandbox is not enabled")

    def test_failed_boot_with_networking(self):
        self.assertEqual(cli._vm_result_line(make_report({"vm": FAILED_BOOT_INFO})),
                         "Windows Sandbox: failed (boot_timeout): the VM did not start within 240 s "
                         "(start-up 4 min 0 s, networking ON)")

    def test_provider_name_fallback_and_no_extras(self):
        self.assertEqual(cli._vm_result_line(make_report({"vm": {"provider": "fake_vm", "state": "done",
                                                                 "ok": True}})), "fake_vm: completed")

    def test_start_up_only(self):
        info = {"title": "Fake Sandbox", "state": "done", "ok": True, "boot_seconds": 42}
        self.assertEqual(cli._vm_result_line(make_report({"vm": info})),
                         "Fake Sandbox: completed (start-up 42.0 s)")

    def test_successful_run_mentions_both_durations(self):
        line = cli._vm_result_line(make_report({"vm": dict(FULL_INFO, networking=True)}))
        self.assertTrue(line.startswith("Windows Sandbox: completed (start-up 42.0 s, "), line)
        self.assertTrue(line.endswith(" 1 min 5 s, networking ON)"), line)
        self.assertIn("in vm 1 min 5 s", line.lower())

    def test_time_in_vm_label_keeps_its_capitals(self):
        # Regression: cli._vm_result_line() used to lower-case the labels and printed "in vm 1 min 5 s".
        self.assertEqual(cli._vm_result_line(make_report({"vm": FULL_INFO})),
                         "Windows Sandbox: completed (start-up 42.0 s, in VM 1 min 5 s)")


class VMDecisionLinesTests(unittest.TestCase):
    def setUp(self):
        self.cfg = make_config(self)
        self.physical = host_env()
        self.in_vm = host_env(is_vm=True, vm_type="VMware")

    def lines(self, decision, env=None):
        return cli._vm_decision_lines(decision, self.cfg, env or self.physical)

    def test_vm_used_networking_off(self):
        decision = VMDecision(True, "auto", PROVIDER, reason="Fake Sandbox is available", hint="not shown")
        self.assertEqual(self.lines(decision), [
            "Dynamic analysis: in a disposable Fake Sandbox (networking off) - the sample is not executed on "
            "this computer"])

    def test_vm_used_networking_on(self):
        self.cfg.set("vm.networking", True)
        decision = VMDecision(True, "always", PROVIDER, reason="Fake Sandbox is available")
        self.assertEqual(self.lines(decision), [
            "Dynamic analysis: in a disposable Fake Sandbox (networking ON - the sample can reach the internet) - "
            "the sample is not executed on this computer"])

    def test_vm_required_but_unusable(self):
        decision = VMDecision(False, "always", PROVIDER, reason="Windows Sandbox is not enabled",
                              hint="Enable 'Windows Sandbox' in 'Turn Windows features on or off'")
        self.assertEqual(self.lines(decision), [
            "Dynamic analysis: SKIPPED - a disposable VM is required but Fake Sandbox cannot be used: "
            "Windows Sandbox is not enabled",
            "    Enable 'Windows Sandbox' in 'Turn Windows features on or off'"])

    def test_vm_required_wins_over_running_inside_a_vm(self):
        decision = VMDecision(False, "always", PROVIDER, reason="not enabled")
        self.assertEqual(self.lines(decision, self.in_vm), [
            "Dynamic analysis: SKIPPED - a disposable VM is required but Fake Sandbox cannot be used: not enabled"])

    def test_inside_a_vm(self):
        decision = VMDecision(False, "auto", reason="ADAPT already runs inside a virtual machine")
        self.assertEqual(self.lines(decision, self.in_vm),
                         ["Dynamic analysis: on this machine (it is a virtual machine)"])
        never = VMDecision(False, "never", reason="disposable VM disabled (vm.mode = never)")
        self.assertEqual(self.lines(never, self.in_vm),
                         ["Dynamic analysis: on this machine (it is a virtual machine)"])

    def test_vm_disabled(self):
        decision = VMDecision(False, "never", reason="disposable VM disabled (vm.mode = never)")
        self.assertEqual(self.lines(decision), ["Dynamic analysis: on THIS computer (disposable VM disabled)"])

    def test_vm_not_available_in_auto_mode(self):
        decision = VMDecision(False, "auto", PROVIDER, reason="Windows Sandbox is not enabled",
                              hint="Run ADAPT inside a VM or enable Windows Sandbox")
        self.assertEqual(self.lines(decision), [
            "Dynamic analysis: disposable Fake Sandbox not available - Windows Sandbox is not enabled",
            "    Run ADAPT inside a VM or enable Windows Sandbox"])

    def test_no_hint_line_without_hint(self):
        decision = VMDecision(False, "auto", PROVIDER, reason="the packaged ADAPT build was not found")
        self.assertEqual(self.lines(decision), [
            "Dynamic analysis: disposable Fake Sandbox not available - the packaged ADAPT build was not found"])

    def test_decisions_from_decide_without_a_provider_check(self):
        # decide() returns before touching any provider for 'never' and for 'auto' inside a VM
        with mock.patch.object(vm_pkg, "get_provider", side_effect=AssertionError("provider created")):
            never = vm_pkg.decide(self.cfg, SimpleNamespace(vm_mode="never"), self.physical)
            inside = vm_pkg.decide(self.cfg, SimpleNamespace(vm_mode=""), self.in_vm)
        self.assertEqual(self.lines(never), ["Dynamic analysis: on THIS computer (disposable VM disabled)"])
        self.assertEqual(self.lines(inside, self.in_vm),
                         ["Dynamic analysis: on this machine (it is a virtual machine)"])

    def test_unknown_provider_line_does_not_repeat_disposable(self):
        # Regression: VMDecision.title is "disposable VM" when decide() could not create the provider (e.g. a
        # typo in vm.provider). cli._vm_decision_lines() used to print "Dynamic analysis: disposable disposable
        # VM not available - ..." in auto mode on a physical host.
        def unknown(name, _config):
            raise KeyError(f"unknown VM provider '{name}' (available: fake_vm)")

        self.cfg.set("vm.provider", "hyperv")
        with mock.patch.object(vm_pkg, "provider_names", return_value=["fake_vm"]), \
                mock.patch.object(vm_pkg, "get_provider", side_effect=AssertionError("real provider")):
            decision = vm_pkg.decide(self.cfg, SimpleNamespace(vm_mode=""), self.physical, provider_factory=unknown)
        self.assertIsNone(decision.provider)
        lines = self.lines(decision)
        self.assertNotIn("disposable disposable", lines[0])
        self.assertIn("unknown VM provider 'hyperv'", lines[0])

    def test_vm_required_but_provider_unknown(self):
        decision = VMDecision(False, "always", None, reason="unknown VM provider 'hyperv'",
                              hint="Set vm.provider to one of: windows_sandbox")
        self.assertEqual(self.lines(decision), [
            "Dynamic analysis: SKIPPED - a disposable VM is required but none can be used: "
            "unknown VM provider 'hyperv'",
            "    Set vm.provider to one of: windows_sandbox"])


class VMSummaryLinesTests(unittest.TestCase):
    def test_available(self):
        summary = {"provider": "windows_sandbox", "title": "Windows Sandbox", "available": True, "reason": "",
                   "hint": "not shown when available", "mode": "auto", "networking": False}
        self.assertEqual(cli._vm_summary_lines(summary), [
            "Disposable VM (Windows Sandbox): available",
            "    mode: auto | networking: off (setting vm.networking)"])

    def test_not_available_with_hint_and_networking(self):
        summary = {"provider": "windows_sandbox", "title": "Windows Sandbox", "available": False,
                   "reason": "Windows Sandbox is not enabled",
                   "hint": "Enable 'Windows Sandbox' in 'Turn Windows features on or off'", "mode": "always",
                   "networking": True}
        self.assertEqual(cli._vm_summary_lines(summary), [
            "Disposable VM (Windows Sandbox): NOT available - Windows Sandbox is not enabled",
            "    Enable 'Windows Sandbox' in 'Turn Windows features on or off'",
            "    mode: always | networking: ON (setting vm.networking)"])

    def test_title_falls_back_to_provider(self):
        summary = {"provider": "hyperv", "title": "", "available": False, "reason": "unknown VM provider",
                   "hint": "", "mode": "never", "networking": False}
        self.assertEqual(cli._vm_summary_lines(summary), [
            "Disposable VM (hyperv): NOT available - unknown VM provider",
            "    mode: never | networking: off (setting vm.networking)"])

    def test_empty_summary(self):
        self.assertEqual(cli._vm_summary_lines({}), [
            "Disposable VM (disposable VM): NOT available - unknown reason",
            "    mode: auto | networking: off (setting vm.networking)"])


# ======================================================================
# adapt.cli: parser and guest dispatch
# ======================================================================


class ParserTests(unittest.TestCase):
    def parse(self, *argv):
        return cli.build_parser().parse_args(list(argv))

    def parse_error(self, *argv) -> str:
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as cm:
            self.parse(*argv)
        self.assertEqual(cm.exception.code, 2)
        return err.getvalue()

    def test_vm_flags(self):
        self.assertEqual(self.parse("analyze", "x.exe", "--vm").vm_mode, "always")
        self.assertEqual(self.parse("analyze", "--no-vm", "x.exe").vm_mode, "never")
        self.assertEqual(self.parse("analyze", "x.exe").vm_mode, "")
        self.assertEqual(self.parse("a", "x.exe", "y.dll", "--vm").vm_mode, "always")

    def test_vm_flags_are_mutually_exclusive(self):
        self.assertIn("not allowed with argument", self.parse_error("analyze", "x.exe", "--vm", "--no-vm"))
        self.assertIn("not allowed with argument", self.parse_error("analyze", "--no-vm", "--vm", "x.exe"))

    def test_vm_flag_only_exists_for_analyze(self):
        self.parse_error("guest", "job.json", "--out", "out", "--vm")
        self.parse_error("tools", "--vm")

    def test_guest_arguments(self):
        args = self.parse("guest", r"C:\ADAPT_In\job.json", "--out", r"C:\ADAPT_Out")
        self.assertEqual((args.command, args.job, args.out, args.allow_host),
                         ("guest", r"C:\ADAPT_In\job.json", r"C:\ADAPT_Out", False))
        self.assertTrue(self.parse("guest", "job.json", "--out", "o", "--allow-host").allow_host)

    def test_guest_requires_out_and_job(self):
        self.assertIn("--out", self.parse_error("guest", r"C:\ADAPT_In\job.json"))
        self.parse_error("guest", "--out", r"C:\ADAPT_Out")

    def test_help_texts_explain_the_vm_options(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as cm:
            self.parse("analyze", "--help")
        self.assertEqual(cm.exception.code, 0)
        text = " ".join(out.getvalue().split())
        self.assertIn("--vm", text)
        self.assertIn("--no-vm", text)
        self.assertIn("disposable VM (Windows Sandbox)", text)
        self.assertIn("the sample is never executed on this computer", text)
        top = " ".join(cli.build_parser().format_help().split())
        self.assertIn("internal: guest agent that runs inside the disposable VM", top)

    def test_main_dispatches_guest_and_returns_its_exit_code(self):
        from adapt.core.vm import guest

        with mock.patch.object(guest, "run_guest", return_value=guest.EXIT_REFUSED) as run_guest, \
                mock.patch.object(cli, "_load_config", side_effect=AssertionError("config loaded")) as load:
            rc = cli.main(["guest", r"C:\ADAPT_In\job.json", "--out", r"C:\ADAPT_Out"])
        self.assertEqual(rc, guest.EXIT_REFUSED)
        run_guest.assert_called_once_with(r"C:\ADAPT_In\job.json", r"C:\ADAPT_Out", allow_host=False, verbose=False)
        load.assert_not_called()

    def test_main_passes_allow_host_and_verbose_to_the_guest(self):
        from adapt.core.vm import guest

        with mock.patch.object(guest, "run_guest", return_value=0) as run_guest, \
                mock.patch.object(cli, "_load_config", side_effect=AssertionError("config loaded")):
            rc = cli.main(["-v", "guest", "job.json", "--out", "out", "--allow-host"])
        self.assertEqual(rc, 0)
        run_guest.assert_called_once_with("job.json", "out", allow_host=True, verbose=True)


# ======================================================================
# adapt.cli: progress printer
# ======================================================================


class ProgressPrinterTests(unittest.TestCase):
    def setUp(self):
        self.out = Capture()
        self.clock = Clock()
        for patcher in (mock.patch.object(cli, "_print", self.out), mock.patch.object(cli, "time", self.clock)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def feed(self, printer, events):
        """events: (seconds since start, percent, stage, message)"""
        start = self.clock.now
        for at, percent, stage, message in events:
            self.clock.now = start + at
            printer(EV_PROGRESS, {"sample_index": 0, "sample_count": 1, "percent": percent, "stage": stage,
                                  "message": message, "sample": "sample.exe"})

    def test_line_format(self):
        printer = cli._ProgressPrinter(False)
        self.feed(printer, [(0, 31, "vm", "Preparing Windows Sandbox"), (1, 100, "done", "Finished")])
        printer(EV_PROGRESS, {"stage": "post", "message": "Correlating results"})
        self.assertEqual(self.out.lines, ["    [ 31.0%] vm: Preparing Windows Sandbox",
                                          "    [100.0%] done: Finished",
                                          "    [  0.0%] post: Correlating results"])

    def test_every_distinct_vm_step_is_printed(self):
        printer = cli._ProgressPrinter(False)
        self.feed(printer, [(0, 31, "vm", "Preparing Windows Sandbox"),
                            (0.1, 32, "vm", "Starting Windows Sandbox (networking off)"),
                            (0.2, 33, "vm", "Windows Sandbox started in 27s - guest agent running")])
        self.assertEqual(len(self.out.lines), 3)

    def test_identical_vm_step_is_suppressed(self):
        printer = cli._ProgressPrinter(False)
        self.feed(printer, [(0, 74, "vm", "Closing Windows Sandbox"), (60, 74, "vm", "Closing Windows Sandbox"),
                            (61, 74, "vm", "Importing the results from the VM"),
                            (62, 74, "vm", "Closing Windows Sandbox")])
        self.assertEqual(self.out.lines, ["    [ 74.0%] vm: Closing Windows Sandbox",
                                          "    [ 74.0%] vm: Importing the results from the VM",
                                          "    [ 74.0%] vm: Closing Windows Sandbox"])

    def test_boot_wait_is_printed_at_most_every_15_seconds(self):
        printer = cli._ProgressPrinter(False)
        events = [(at, 32, "vm", f"Waiting for Windows Sandbox to start ({at:.0f}s)")
                  for at in (0, 5, 14.9, 15, 20, 30)]
        self.feed(printer, events)
        self.assertEqual(self.out.lines, ["    [ 32.0%] vm: Waiting for Windows Sandbox to start (0s)",
                                          "    [ 32.0%] vm: Waiting for Windows Sandbox to start (15s)",
                                          "    [ 32.0%] vm: Waiting for Windows Sandbox to start (30s)"])

    def test_other_vm_steps_are_not_held_back_by_the_wait_throttle(self):
        printer = cli._ProgressPrinter(False)
        self.feed(printer, [(0, 32, "vm", "Waiting for Windows Sandbox to start (0s)"),
                            (2, 33, "vm", "Windows Sandbox started in 2s - guest agent running")])
        self.assertEqual(len(self.out.lines), 2)

    def test_sample_running_is_printed_at_most_every_10_seconds(self):
        for prefix in ("", "VM: "):
            with self.subTest(prefix=prefix):
                self.out.lines.clear()
                printer = cli._ProgressPrinter(False)
                self.feed(printer, [(at, 40 + at, "dynamic", f"{prefix}Sample running {at:.0f}s / 60s")
                                    for at in (0, 5, 9.99, 10, 15, 20)])
                self.assertEqual(self.out.lines, [f"    [ 40.0%] dynamic: {prefix}Sample running 0s / 60s",
                                                  f"    [ 50.0%] dynamic: {prefix}Sample running 10s / 60s",
                                                  f"    [ 60.0%] dynamic: {prefix}Sample running 20s / 60s"])
                self.clock.now += 1000

    def test_other_stages_are_printed_only_when_the_stage_changes(self):
        printer = cli._ProgressPrinter(False)
        self.feed(printer, [(0, 1, "static", "Static analysis"), (1, 10, "static", "PE analysis"),
                            (2, 31, "dynamic", "Preparing dynamic analysis"), (3, 32, "dynamic", "Starting Sysmon"),
                            (4, 76, "post", "Correlating results")])
        self.assertEqual(self.out.lines, ["    [  1.0%] static: Static analysis",
                                          "    [ 31.0%] dynamic: Preparing dynamic analysis",
                                          "    [ 76.0%] post: Correlating results"])

    def test_realistic_disposable_vm_run(self):
        printer = cli._ProgressPrinter(False)
        wait = "Waiting for Windows Sandbox to start ({}s)"
        running = "VM: Sample running {}s / 60s (2 live process(es))"
        self.feed(printer, [
            (0, 1, "static", "Static analysis"),
            (1, 20, "static", "PE analysis"),
            (2, 31, "vm", "Preparing Windows Sandbox"),
            (3, 32, "vm", "Starting Windows Sandbox (networking off)"),
            (8, 32.0, "vm", wait.format(5)),
            (13, 32.1, "vm", wait.format(10)),
            (18, 32.1, "vm", wait.format(15)),
            (23, 32.2, "vm", wait.format(20)),
            (28, 32.2, "vm", wait.format(25)),
            (30, 33, "vm", "Windows Sandbox started in 27s - guest agent running"),
            (31, 35, "dynamic", "VM: Preparing dynamic analysis"),
            (32, 36, "dynamic", "VM: Starting Process monitor"),
            (35, 40, "dynamic", running.format(0)),
            (41, 45, "dynamic", running.format(6)),
            (46, 50, "dynamic", running.format(11)),
            (51, 55, "dynamic", running.format(16)),
            (100, 73, "dynamic", "VM: Waiting for logs to settle"),
            (101, 74, "vm", "Stopping the sample in the VM"),
            (102, 74, "vm", "Closing Windows Sandbox"),
            (103, 74, "vm", "Importing the results from the VM"),
            (104, 74, "vm", "Importing the results from the VM"),
            (105, 76, "post", "Correlating results"),
        ])
        self.assertEqual(self.out.lines, [
            "    [  1.0%] static: Static analysis",
            "    [ 31.0%] vm: Preparing Windows Sandbox",
            "    [ 32.0%] vm: Starting Windows Sandbox (networking off)",
            "    [ 32.0%] vm: Waiting for Windows Sandbox to start (5s)",
            "    [ 32.2%] vm: Waiting for Windows Sandbox to start (20s)",
            "    [ 33.0%] vm: Windows Sandbox started in 27s - guest agent running",
            "    [ 35.0%] dynamic: VM: Preparing dynamic analysis",
            "    [ 45.0%] dynamic: VM: Sample running 6s / 60s (2 live process(es))",
            "    [ 55.0%] dynamic: VM: Sample running 16s / 60s (2 live process(es))",
            "    [ 74.0%] vm: Stopping the sample in the VM",
            "    [ 74.0%] vm: Closing Windows Sandbox",
            "    [ 74.0%] vm: Importing the results from the VM",
            "    [ 76.0%] post: Correlating results",
        ])

    def test_sample_started_lines(self):
        printer = cli._ProgressPrinter(False)
        printer(EV_SAMPLE_STARTED, {"sample_index": 0, "sample_count": 2, "path": r"C:\samples\a.exe",
                                    "name": "a.exe", "output_dir": r"C:\reports\run_a"})
        self.assertEqual(self.out.lines, ["\n[1/2] a.exe", r"    output: C:\reports\run_a"])

    def finished(self, printer, report, html=r"C:\reports\run_a\report.html"):
        printer(EV_SAMPLE_FINISHED, {"sample_index": 0, "sample_count": 1, "report": report, "html_report": html,
                                     "verdict": report.verdict if report else "", "cancelled": False})

    def test_sample_finished_with_vm_line(self):
        info = {"title": "Windows Sandbox", "state": "done", "ok": True, "boot_seconds": 42, "networking": True}
        report = make_report({"vm": info}, verdict="malicious", score=87)
        self.finished(cli._ProgressPrinter(False), report)
        self.assertEqual(self.out.lines, [
            "    verdict: MALICIOUS  score: 87/100  findings: 0  rules: 0  errors: 0",
            "    vm:      Windows Sandbox: completed (start-up 42.0 s, networking ON)",
            r"    report:  C:\reports\run_a\report.html"])

    def test_sample_finished_without_vm(self):
        report = make_report(verdict="clean", score=3)
        report.add_error("dynamic", "boom")
        self.finished(cli._ProgressPrinter(False), report, html="")
        self.assertEqual(self.out.lines, ["    verdict: CLEAN  score: 3/100  findings: 0  rules: 0  errors: 1"])

    def test_sample_finished_without_report_prints_nothing(self):
        self.finished(cli._ProgressPrinter(False), None)
        self.assertEqual(self.out.lines, [])

    def test_quiet_mode(self):
        printer = cli._ProgressPrinter(True)
        printer(EV_SAMPLE_STARTED, {"sample_index": 0, "sample_count": 1, "name": "a.exe", "output_dir": "x"})
        self.feed(printer, [(0, 31, "vm", "Preparing Windows Sandbox"),
                            (20, 32, "vm", "Waiting for Windows Sandbox to start (20s)"),
                            (30, 40, "dynamic", "VM: Sample running 0s / 60s")])
        self.assertEqual(self.out.lines, [])
        # -q means "only warnings and the final summary": the per-sample verdict is still printed
        self.finished(printer, make_report({"vm": UNAVAILABLE_INFO}, verdict="unknown"), html="")
        self.assertEqual(self.out.lines, [
            "    verdict: UNKNOWN  score: 0/100  findings: 0  rules: 0  errors: 0",
            "    vm:      Windows Sandbox: not used: Windows Sandbox is not enabled"])


# ======================================================================
# adapt.cli: commands (analyze banner and prompt, tools, env)
# ======================================================================


class _FakePipeline:
    def __init__(self, env: EnvironmentInfo, out: Capture, emit_report=None):
        self.environment = env
        self.plugins = SimpleNamespace(names=lambda: ["json_report"])
        self.cancel = CancelToken()
        self.confirm_physical_host = None
        self.bus = None
        self.calls: list = []
        self._out = out
        self._emit_report = emit_report

    def analyze_batch(self, files, options):
        self.calls.append((list(files), options, len(self._out.lines)))
        if self._emit_report is not None:
            self.bus.emit(EV_SAMPLE_FINISHED, sample_index=0, sample_count=1, path=files[0], name="sample.exe",
                          output_dir="out", verdict="suspicious", score=40, report=self._emit_report,
                          html_report="", cancelled=False)
        return [SimpleNamespace(report=make_report(), output_dir=Path(files[0]).parent, shared={})]


class CommandWiringTests(unittest.TestCase):
    def setUp(self):
        self.tmp = temp_dir(self)
        self.cfg = Config(user_file=self.tmp / "user_config.yaml")
        self.sample = self.tmp / "sample.exe"
        self.sample.write_bytes(b"MZ" + b"\0" * 64)
        self.out = Capture()
        self.decide = mock.MagicMock(name="decide")
        self.summary = mock.MagicMock(name="availability_summary",
                                      side_effect=AssertionError("availability check must not run"))
        patches = [
            mock.patch.object(cli, "_print", self.out),
            mock.patch.object(cli, "_load_config", return_value=self.cfg),
            mock.patch.object(cli, "_setup_logging"),
            mock.patch.object(vm_pkg, "decide", self.decide),
            mock.patch.object(vm_pkg, "availability_summary", self.summary),
            mock.patch.object(vm_pkg, "get_provider", side_effect=AssertionError("real VM provider created")),
        ]
        for patcher in patches:
            patcher.start()
            self.addCleanup(patcher.stop)

    def analyze(self, *extra, env=None, decision=None, emit_report=None):
        self.decide.return_value = decision or VMDecision(True, "auto", PROVIDER, reason="available")
        fake = _FakePipeline(env or host_env(), self.out, emit_report)

        def make_pipeline(config, bus=None):
            self.assertIs(config, self.cfg)
            fake.bus = bus
            return fake

        argv = [a for a in extra if a in ("-q", "-v")] + ["analyze", str(self.sample)] + \
            [a for a in extra if a not in ("-q", "-v")]
        with mock.patch("adapt.core.pipeline.AnalysisPipeline", side_effect=make_pipeline):
            rc = cli.main(argv)
        self.assertEqual(rc, 0)
        self.assertEqual(len(fake.calls), 1)
        return fake

    def decision_lines(self):
        idx = next(i for i, line in enumerate(self.out.lines) if line.startswith("Samples: 1 |"))
        return idx, self.out.lines[idx + 1:]

    def test_vm_flag_reaches_decide_and_the_pipeline(self):
        fake = self.analyze("--vm")
        options = self.decide.call_args.args[1]
        self.assertEqual(options.vm_mode, "always")
        self.assertIs(self.decide.call_args.args[0], self.cfg)
        self.assertIs(self.decide.call_args.args[2], fake.environment)
        self.assertIs(fake.calls[0][1], options)
        self.assertEqual(fake.calls[0][0], [str(self.sample)])

    def test_no_vm_and_default_modes(self):
        self.analyze("--no-vm", decision=VMDecision(False, "never", reason="disposable VM disabled"))
        self.assertEqual(self.decide.call_args.args[1].vm_mode, "never")
        self.decide.reset_mock()
        self.analyze()
        self.assertEqual(self.decide.call_args.args[1].vm_mode, "")

    def test_banner_shows_where_the_sample_runs_before_the_run(self):
        fake = self.analyze("--vm", decision=VMDecision(True, "always", PROVIDER, reason="available"))
        self.assertEqual(self.out.lines[0], f"{APP_FULL_NAME} {__version__}")
        self.assertEqual(self.out.lines[1], "Host: Physical host | admin: no | Sysmon: not running")
        idx, after = self.decision_lines()
        self.assertEqual(idx, 2)
        self.assertEqual(after, ["Dynamic analysis: in a disposable Fake Sandbox (networking off) - the sample is "
                                 "not executed on this computer"])
        self.assertEqual(fake.calls[0][2], len(self.out.lines))  # everything was printed before the run

    def test_banner_when_the_required_vm_cannot_be_used(self):
        decision = VMDecision(False, "always", PROVIDER, reason="Windows Sandbox is not enabled",
                              hint="Enable Windows Sandbox")
        self.analyze("--vm", decision=decision)
        _, after = self.decision_lines()
        self.assertEqual(after, ["Dynamic analysis: SKIPPED - a disposable VM is required but Fake Sandbox cannot "
                                 "be used: Windows Sandbox is not enabled", "    Enable Windows Sandbox"])

    def test_no_dynamic_skips_the_vm_decision(self):
        fake = self.analyze("--no-dynamic", "--vm")
        self.decide.assert_not_called()
        self.assertFalse(any(line.startswith("Dynamic analysis") for line in self.out.lines))
        self.assertIn("| dynamic: False |", self.out.lines[2])
        self.assertIsNone(fake.confirm_physical_host)

    def test_quiet_prints_no_banner_but_still_decides(self):
        self.analyze("-q", "--vm")
        self.assertEqual(self.out.lines, [])
        self.decide.assert_called_once()

    def test_per_sample_vm_line_reaches_the_console(self):
        report = make_report({"vm": FAILED_BOOT_INFO}, verdict="suspicious", score=40)
        self.analyze(emit_report=report)
        self.assertIn("    vm:      Windows Sandbox: failed (boot_timeout): the VM did not start within 240 s "
                      "(start-up 4 min 0 s, networking ON)", self.out.lines)

    def test_prompt_is_only_installed_on_a_physical_host_without_allow_host(self):
        self.assertTrue(callable(self.analyze().confirm_physical_host))
        self.assertIsNone(self.analyze("--allow-host").confirm_physical_host)
        self.assertIsNone(self.analyze(env=host_env(is_vm=True, vm_type="VMware")).confirm_physical_host)

    # ------------------------------------------------------------ prompt
    def confirm_with(self, reply, decision=None, tty=True, ctx="default"):
        confirm = self.analyze().confirm_physical_host
        self.out.lines.clear()
        if ctx == "default":
            ctx = SimpleNamespace(shared={"vm_decision": decision} if decision is not None else {})
        stdin = SimpleNamespace(isatty=lambda: tty)
        side = reply if isinstance(reply, BaseException) else None
        with mock.patch("sys.stdin", stdin), \
                mock.patch("builtins.input", side_effect=side, return_value=reply) as ask:
            first = confirm(ctx)
            second = confirm(ctx)
        return first, second, ask

    def test_prompt_explains_why_the_vm_is_not_used_and_caches_the_answer(self):
        decision = VMDecision(False, "auto", PROVIDER, reason="Windows Sandbox is not enabled",
                              hint="Enable Windows Sandbox in 'Turn Windows features on or off'")
        first, second, ask = self.confirm_with("YES", decision)
        self.assertTrue(first)
        self.assertTrue(second)
        ask.assert_called_once_with("!!! Type YES to execute samples on this host anyway: ")
        self.assertEqual(self.out.lines, [
            "\n!!! WARNING: this machine does not look like a virtual machine.",
            "!!! A disposable Fake Sandbox cannot be used: Windows Sandbox is not enabled",
            "!!! Enable Windows Sandbox in 'Turn Windows features on or off'",
            "!!! Dynamic analysis EXECUTES the sample and may infect this computer."])

    def test_prompt_answers(self):
        for reply, expected in ((" YES \n", True), ("yes", False), ("", False), ("YES please", False)):
            with self.subTest(reply=reply):
                first, second, ask = self.confirm_with(reply)
                self.assertIs(first, expected)
                self.assertIs(second, expected)
                ask.assert_called_once()

    def test_prompt_eof_means_no(self):
        first, _, _ = self.confirm_with(EOFError())
        self.assertFalse(first)

    def test_prompt_without_a_console_refuses_silently(self):
        first, second, ask = self.confirm_with("YES", tty=False)
        self.assertFalse(first)
        self.assertFalse(second)
        ask.assert_not_called()
        self.assertEqual(self.out.lines, [])
        with mock.patch("sys.stdin", None), mock.patch("builtins.input", return_value="YES") as ask:
            self.assertFalse(self.analyze().confirm_physical_host(None))
        ask.assert_not_called()

    def test_prompt_without_vm_details(self):
        expected = ["\n!!! WARNING: this machine does not look like a virtual machine.",
                    "!!! Dynamic analysis EXECUTES the sample and may infect this computer."]
        cases = {"no decision": SimpleNamespace(shared={}), "no ctx": None,
                 "no provider": SimpleNamespace(shared={"vm_decision": VMDecision(False, "auto", reason="unknown")}),
                 "no reason": SimpleNamespace(shared={"vm_decision": VMDecision(False, "auto", PROVIDER)})}
        for name, ctx in cases.items():
            with self.subTest(name):
                first, _, ask = self.confirm_with("YES", ctx=ctx)
                self.assertTrue(first)
                self.assertEqual(self.out.lines, expected)

    # ------------------------------------------------------- tools / env
    def summary_dict(self):
        return {"provider": "windows_sandbox", "title": "Windows Sandbox", "available": False,
                "reason": "Windows Sandbox is not enabled", "hint": "Enable Windows Sandbox", "details": {},
                "mode": "auto", "networking": False, "build_error": ""}

    def test_tools_prints_the_vm_summary(self):
        self.summary.side_effect = None
        self.summary.return_value = self.summary_dict()
        with mock.patch("adapt.core.tools.ToolLocator") as locator_cls:
            locator_cls.return_value.detect_all.return_value = {"tshark": r"C:\Wireshark\tshark.exe", "ghidra": None}
            locator_cls.return_value.invalid = {}
            self.assertEqual(cli.main(["tools"]), 0)
        self.summary.assert_called_once_with(self.cfg)
        self.assertEqual(self.out.lines, [
            r"  tshark     C:\Wireshark\tshark.exe",
            "  ghidra     -- not found --",
            "",
            "Disposable VM (Windows Sandbox): NOT available - Windows Sandbox is not enabled",
            "    Enable Windows Sandbox",
            "    mode: auto | networking: off (setting vm.networking)"])

    def test_tools_json_contains_the_vm_summary(self):
        self.summary.side_effect = None
        self.summary.return_value = self.summary_dict()
        with mock.patch("adapt.core.tools.ToolLocator") as locator_cls:
            locator_cls.return_value.detect_all.return_value = {"tshark": None}
            locator_cls.return_value.invalid = {"ghidra": r"C:\missing"}
            self.assertEqual(cli.main(["tools", "--json"]), 0)
        self.assertEqual(len(self.out.lines), 1)
        data = json.loads(self.out.lines[0])
        self.assertEqual(data, {"tools": {"tshark": None}, "invalid_settings": {"ghidra": r"C:\missing"},
                                "vm": self.summary_dict()})

    def test_env_prints_the_vm_summary(self):
        self.summary.side_effect = None
        self.summary.return_value = dict(self.summary_dict(), available=True, networking=True)
        with mock.patch("adapt.core.environment.detect_environment", return_value=host_env()):
            self.assertEqual(cli.main(["env"]), 0)
        self.summary.assert_called_once_with(self.cfg)
        self.assertEqual(json.loads(self.out.lines[0])["hostname"], "ANALYST-WS01")
        self.assertEqual(self.out.lines[1:], ["\nPhysical host", "Disposable VM (Windows Sandbox): available",
                                              "    mode: auto | networking: ON (setting vm.networking)"])


# ======================================================================
# adapt.plugins.rules._common: guest folders and private names stay out of rules
# ======================================================================


def rule_ctx(staged_path: str = "", output_dir=None, environment=None, meta=None):
    report = SimpleNamespace(sample=SimpleNamespace(staged_path=staged_path), meta=meta if meta is not None else {})
    ctx = SimpleNamespace(report=report, environment=environment)
    if output_dir is not None:
        ctx.output_dir = output_dir
    return ctx


class StagingPathTests(unittest.TestCase):
    POSITIVE = [
        r"C:\ADAPT_In\job.json",
        r"C:\ADAPT_Out\result\artifacts\pcap\capture.pcapng",
        r"C:\ADAPT_Run\adapt-cli.exe",
        r"C:\Users\WDAGUtilityAccount\AppData\Local\Temp\ADAPT_Staging\20250101_1a2b\sample.exe",
        r"C:\Users\analyst\AppData\Local\Temp\ADAPT_VM\run_1a2b\in\job.json",
        r"%TEMP%\ADAPT_Staging\run1\s.exe",
        "c:/adapt_out/result/report.json",
        r"C:\ADAPT_IN",
        "C:\\adapt_vm\\",
        r"C:\ADAPT\adapt-cli.exe",
        r"D:\ADAPT\_internal\python313.dll",
        r"C:\ADAPT",
        "c:/adapt",
        "C:\\ADAPT\\",
        r"\\?\C:\ADAPT\x",
        r"\Device\HarddiskVolume3\ADAPT_Out\x",
        r'"C:\ADAPT\adapt-cli.exe" guest C:\ADAPT_In\job.json --out C:\ADAPT_Out',
    ]
    NEGATIVE = [
        r"C:\ADAPTER\x",
        r"C:\Program Files\ADAPTx",
        r"D:\data\myADAPT_Instance",
        r"C:\ADAPT_Instance\x",
        r"C:\ADAPT_Staging2\x",
        r"C:\ADAPT.bak\x",
        r"C:\ADAPT_Out.txt",
        r"C:\Users\bob\Documents\adapt_notes.txt",
        r"C:\Windows\System32\cmd.exe",
        r"C:\Tools\ADAPT\adapt-cli.exe",
    ]

    def test_guest_and_staging_folders(self):
        ctx = rule_ctx()
        for path in self.POSITIVE:
            with self.subTest(path=path):
                self.assertTrue(C.is_staging_path(ctx, path))
                self.assertTrue(C.mentions_analysis_path(ctx, f"cmd /c type {path}"))

    def test_similar_looking_paths_are_not_staging(self):
        ctx = rule_ctx()
        for path in self.NEGATIVE:
            with self.subTest(path=path):
                self.assertFalse(C.is_staging_path(ctx, path))
                self.assertFalse(C.mentions_analysis_path(ctx, path))

    def test_regex_hit_does_not_need_the_context(self):
        self.assertTrue(C.is_staging_path(object(), r"C:\ADAPT_In\job.json"))
        self.assertTrue(C.mentions_analysis_path(object(), r"C:\ADAPT_Out"))
        self.assertTrue(C.is_staging_path(object(), Path(r"C:\ADAPT_Out\result")))

    def test_empty_values(self):
        for value in ("", None):
            with self.subTest(value=value):
                self.assertFalse(C.is_staging_path(object(), value))
                self.assertFalse(C.mentions_analysis_path(object(), value))

    def test_custom_staged_sample_path(self):
        ctx = rule_ctx(staged_path=r"D:\Malware\Stage\20250101_1a2b\sample.exe")
        self.assertTrue(C.is_staging_path(ctx, r"D:\Malware\Stage\20250101_1a2b\sample.exe"))
        self.assertTrue(C.is_staging_path(ctx, "d:/malware/stage/20250101_1a2b/SAMPLE.EXE"))
        self.assertTrue(C.is_staging_path(ctx, r"D:\Malware\Stage\20250101_1a2b\sample.exe\Zone.Identifier"))
        self.assertFalse(C.is_staging_path(ctx, r"D:\Malware\Stage\20250101_1a2b\sample.exe.bak"))
        self.assertFalse(C.is_staging_path(ctx, r"C:\Windows\notepad.exe"))

    def test_output_folder(self):
        out = r"E:\Reports\20250101_120000_sample.exe_1a2b"
        for output_dir in (out, out + "\\", Path(out), out.replace("\\", "/")):
            with self.subTest(output_dir=output_dir):
                ctx = rule_ctx(output_dir=output_dir)
                self.assertTrue(C.is_staging_path(ctx, out + r"\artifacts\capture.pcapng"))
                self.assertTrue(C.is_staging_path(ctx, out.upper()))
                self.assertFalse(C.is_staging_path(ctx, out + r"_old\x"))
                self.assertFalse(C.is_staging_path(ctx, r"E:\Reports"))

    def test_minimal_context(self):
        ctx = SimpleNamespace(report=SimpleNamespace(sample=SimpleNamespace(staged_path="")))  # no output_dir
        self.assertFalse(C.is_staging_path(ctx, r"C:\Windows\System32\cmd.exe"))
        self.assertFalse(C.mentions_analysis_path(ctx, r"C:\Windows\System32\cmd.exe"))

    def test_mentions_analysis_path(self):
        ctx = rule_ctx(staged_path=r"D:\Malware\Stage\run\sample.exe", output_dir=r"E:\Reports\run_1")
        self.assertTrue(C.mentions_analysis_path(ctx, r'cmd /c "D:\Malware\Stage\run\sample.exe" -x'))
        self.assertTrue(C.mentions_analysis_path(ctx, "copy x e:/reports/run_1/artifacts"))
        self.assertFalse(C.mentions_analysis_path(ctx, r"C:\Windows\System32\cmd.exe /c whoami"))

    def test_mentions_ignores_very_short_own_paths(self):
        ctx = rule_ctx(staged_path="C:\\", output_dir="D:\\")
        self.assertFalse(C.mentions_analysis_path(ctx, r"C:\Windows\notepad.exe D:\data"))


class PrivateMarkerTests(unittest.TestCase):
    def test_environment_user_then_host(self):
        self.assertEqual(C.private_markers(rule_ctx(environment=host_env())), ["analyst", "analyst-ws01"])

    def test_report_imported_from_the_vm_still_hides_the_analyst(self):
        # meta.host is the VM (importer.py:583), meta.analysis_host the computer that started it (importer.py:582)
        meta = {"host": {"hostname": "SANDBOX-7F3A", "username": "WDAGUtilityAccount"},
                "environment": {"hostname": "Sandbox", "username": "CORP\\jdoe"},
                "analysis_host": host_env().to_dict()}
        markers = C.private_markers(rule_ctx(environment=host_env(hostname="BUILD-SRV", username="ci"), meta=meta))
        self.assertEqual(markers, ["build-srv", "sandbox-7f3a", "jdoe", "analyst", "analyst-ws01"])
        self.assertNotIn("wdagutilityaccount", markers)
        self.assertNotIn("sandbox", markers)

    def test_analysis_host_without_a_current_environment(self):
        meta = {"host": {"hostname": "SANDBOX-7F3A", "username": "WDAGUtilityAccount"},
                "analysis_host": {"hostname": "ANALYST-WS01", "username": "analyst", "is_vm": False}}
        markers = C.private_markers(rule_ctx(environment=None, meta=meta))
        self.assertIn("analyst", markers)
        self.assertIn("analyst-ws01", markers)
        self.assertTrue(C.contains_private(r"C:\Users\analyst\AppData\Roaming\evil.exe", markers))
        self.assertTrue(C.contains_private(r"\\ANALYST-WS01\share\x", markers))

    def test_generic_and_short_names_are_ignored(self):
        names = ["user", "Users", "Admin", "Administrator", "SYSTEM", "guest", "test", "default", "public",
                 "owner", "localhost", "home", "Desktop", "windows", "local", "service", "network", "Sandbox",
                 "WDAGUtilityAccount", "bob", "pc1", "", None]
        meta = {"analysis_host": {}, "host": {}}
        for name in names:
            with self.subTest(name=name):
                meta["analysis_host"] = {"username": name, "hostname": name}
                self.assertEqual(C.private_markers(rule_ctx(meta=meta)), [])

    def test_names_are_normalised_and_deduplicated(self):
        env = SimpleNamespace(username="  Alice  ", hostname="DESKTOP-1A2B3C")
        meta = {"host": {"username": "ALICE", "hostname": "desktop-1a2b3c"},
                "analysis_host": {"username": "WORKGROUP\\Alice", "hostname": "Desktop"}}
        self.assertEqual(C.private_markers(rule_ctx(environment=env, meta=meta)), ["alice", "desktop-1a2b3c"])

    def test_meta_must_be_a_dict(self):
        ctx = rule_ctx(environment=host_env(), meta=None)
        ctx.report.meta = "not a dict"
        self.assertEqual(C.private_markers(ctx), ["analyst", "analyst-ws01"])
        no_env = SimpleNamespace(report=SimpleNamespace())  # no environment, no meta
        self.assertEqual(C.private_markers(no_env), [])

    def test_contains_private_matches_whole_words(self):
        markers = ["analyst", "analyst-ws01"]
        cases = [(r"C:\Users\analyst\AppData\x", True), ("ANALYST-WS01.corp.local", True),
                 ("my_analyst_notes.txt", True), ("analysts_guide.pdf", False), ("xanalyst", False),
                 ("C:\\Users\\Public", False), ("", False), (None, False)]
        for text, expected in cases:
            with self.subTest(text=text):
                self.assertIs(C.contains_private(text, markers), expected)
        self.assertFalse(C.contains_private("analyst", []))
        self.assertFalse(C.contains_private("analyst", [""]))


if __name__ == "__main__":
    unittest.main()
