"""HTML and JSON report output of disposable-VM (Windows Sandbox) runs.

Covers:

* ``report.html`` overview: the "Disposable VM" block (``report.dynamic['vm']``) of a completed, a failed
  (boot timeout, networking on, VM not discarded) and an unavailable run - exact rows, their order and the
  block's position between "Environment" and "Execution"; mode / imported-results / malformed values.
* The "Environment" block: "Isolation" (``meta.host``, e.g. "Windows Sandbox (disposable VM)") and the
  "Analysis computer" row (``meta.analysis_host`` - the computer that started the VM).
* Normal reports without ``dynamic.vm`` (or with an empty / malformed one) have no Disposable VM block.
* Escaping: markup in guest-controlled values (VM message, hint, state, Sysmon / Defender messages, host
  names reported by the VM) is HTML-escaped; the page keeps its single template script.
* ``report.json`` / ``summary.json``: ``dynamic.vm``, ``meta.host`` and ``meta.analysis_host`` are kept
  verbatim, ``ctx.shared['vm_decision']`` never leaks into any output, and a report reloaded from
  ``report.json`` renders the same Disposable VM block.

Nothing is executed (process creation is patched to fail) and only temporary directories are written. Run:

    .venv\\Scripts\\python.exe -m unittest tests.reports.test_vm_report -v
"""

from __future__ import annotations

import contextlib
import copy
import html
import json
import logging
import re
import sys
import unittest
from pathlib import Path
from typing import Any, NamedTuple
from unittest import mock

from markupsafe import escape

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _report_fixtures as fx  # noqa: E402  - also puts the project root on sys.path

from adapt.core.environment import EnvironmentInfo  # noqa: E402
from adapt.core.models import AnalysisReport, Sample  # noqa: E402
from adapt.core.vm import VMDecision  # noqa: E402
from adapt.core.vm.windows_sandbox import ENABLE_HINT, WindowsSandboxProvider  # noqa: E402
from adapt.plugins.reports.html_report import HtmlReport  # noqa: E402
from adapt.plugins.reports.json_report import JsonReport  # noqa: E402

NOT_ENABLED_REASON = "Windows Sandbox is not enabled on this computer"
SENTINEL = "SENTINEL-vm-decision-7f3a"
STATIC_WORK = "static analysis, rules and reports"
NOT_DISCARDED = "NO - make sure the Windows Sandbox window was closed"

# ----------------------------------------------------------------------------- environments (meta.host ...)
PHYSICAL = EnvironmentInfo(hostname="ANALYST-WS01", username="analyst", os_name="Windows", os_version="10.0.26100",
                           architecture="AMD64", is_admin=False, is_vm=False)
SANDBOX_HOST = EnvironmentInfo(hostname="8F3C2A1B-SANDBOX", username="WDAGUtilityAccount", os_name="Windows",
                               os_version="10.0.22631", architecture="AMD64", is_admin=True, is_vm=True,
                               vm_type="Windows Sandbox", vm_indicators=["user WDAGUtilityAccount"],
                               is_windows_sandbox=True, sysmon_installed=True, sysmon_running=True)
LAB_VM = EnvironmentInfo(hostname="LAB-VM", username="analyst", os_name="Windows", os_version="10.0.19045",
                         is_vm=True, vm_type="VMware")

# ----------------------------------------------------------------------------- report.dynamic["vm"] samples
VM_DONE = {"provider": "windows_sandbox", "title": "Windows Sandbox", "mode": "auto", "networking": False,
           "memory_mb": 4096, "state": "done", "ok": True, "message": "", "boot_seconds": 41.2,
           "run_seconds": 95.0, "stopped": True,
           "sysmon": {"requested": True, "installed": True, "message": ""},
           "defender": {"requested": True, "message": "real-time protection turned off inside the VM"},
           "imported": {"files_copied": 12, "bytes_copied": 345678, "files_neutralised": 2, "skipped": [],
                        "paths_cleared": 0}}
VM_DONE_ROWS = [
    ("Provider", "Windows Sandbox"),
    ("Mode", "auto (disposable VM when available)"),
    ("Result", "completed"),
    ("Networking", "off (no network access)"),
    ("Memory", "4096 MB"),
    ("Start-up time", "41.2 s"),
    ("Time in the VM", "1 min 35 s"),
    ("Sysmon in the VM", "installed"),
    ("Defender in the VM", "real-time protection turned off inside the VM"),
    ("Results imported", "12 file(s), 337.6 KB; 2 saved with an .infected extension"),
    ("VM discarded", "yes"),
]
VM_BOOT_TIMEOUT = {"provider": "windows_sandbox", "title": "Windows Sandbox", "mode": "always", "networking": True,
                   "memory_mb": 8192, "state": "boot_timeout", "ok": False,
                   "message": "the ADAPT agent in the VM did not report within 240 s", "boot_seconds": 240.0,
                   "run_seconds": 0, "stopped": False, "imported": None,
                   "hint": "Increase vm.boot_timeout (Settings > Virtual machine) or close other programs."}
VM_BOOT_TIMEOUT_ROWS = [
    ("Provider", "Windows Sandbox"),
    ("Mode", "always (disposable VM only)"),
    ("Result", "failed (boot_timeout): the ADAPT agent in the VM did not report within 240 s"),
    ("Networking", "ON - the sample had internet access"),
    ("Memory", "8192 MB"),
    ("Start-up time", "4 min 0 s"),
    ("Results imported", "none"),
    ("VM discarded", NOT_DISCARDED),
    ("How to fix", "Increase vm.boot_timeout (Settings > Virtual machine) or close other programs."),
]
VM_UNAVAILABLE = {"provider": "windows_sandbox", "title": "Windows Sandbox", "mode": "always", "state": "unavailable",
                  "ok": False, "message": NOT_ENABLED_REASON, "hint": ENABLE_HINT, "imported": None}
VM_UNAVAILABLE_ROWS = [
    ("Provider", "Windows Sandbox"),
    ("Mode", "always (disposable VM only)"),
    ("Result", f"not used: {NOT_ENABLED_REASON}"),
    ("How to fix", ENABLE_HINT),
]

EXECUTION = {"method": "CreateProcess", "command_line": r'"C:\Users\WDAGUtilityAccount\Desktop\invoice.exe"',
             "root_pid": 4242, "exit_reason": "timeout"}
SKIPPED_EXECUTION = {"skipped": True, "reason": "the disposable VM could not be used (vm.mode = always)"}

ROW_RE = re.compile(r"<tr><th>(.*?)</th><td>(.*?)</td></tr>", re.S)
VM_HEADING = "<h3>Disposable VM</h3>"
RAW_VM_BLOCK = '<span class="btitle">Disposable VM</span><code class="bkey">vm</code>'


# ----------------------------------------------------------------------------- helpers
class Rendered(NamedTuple):
    ctx: Any
    text: str          # report.html
    warnings: list     # WARNING+ messages of the report plugins
    written: list      # paths returned by HtmlReport.write() + JsonReport.write()
    decision: Any      # the sentinel placed in ctx.shared["vm_decision"]


class _Records(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.records: list[logging.LogRecord] = []

    def emit(self, record):
        self.records.append(record)


@contextlib.contextmanager
def captured_plugin_logs():
    """Records of every report plugin logger (the fixtures silence ``adapt`` below CRITICAL)."""
    logger = logging.getLogger("adapt.plugin")
    handler = _Records()
    old_level = logger.level
    logger.setLevel(logging.DEBUG)
    logger.addHandler(handler)
    try:
        yield handler.records
    finally:
        logger.removeHandler(handler)
        logger.setLevel(old_level)


@contextlib.contextmanager
def no_processes():
    """Writing a report must never start a process (PowerShell, WindowsSandbox.exe, ...)."""
    boom = AssertionError("a report plugin tried to start a process")
    with mock.patch("subprocess.Popen", side_effect=boom), mock.patch("subprocess.run", side_effect=boom), \
            mock.patch("os.startfile", side_effect=boom, create=True):
        yield


def report_config():
    cfg = fx.config()  # copy of the user's configuration, never saved
    cfg.set("plugins.json_report.write_summary", True)
    cfg.set("plugins.json_report.indent", 2)
    return cfg


def _plain(value):
    return value.to_dict() if isinstance(value, EnvironmentInfo) else copy.deepcopy(value)


def vm_report(vm: Any = None, *, host: Any = SANDBOX_HOST, analysis_host: Any = PHYSICAL,
              execution: Any = None) -> AnalysisReport:
    """A report as the pipeline leaves it after a run (``vm``/``analysis_host`` None = key not present)."""
    sample = Sample(path=r"C:\Samples\invoice.exe", name="invoice.exe", size=2048, md5=fx.MD5, sha1=fx.SHA1,
                    sha256=fx.SHA256, file_type="PE32 executable (GUI) Intel 80386, for MS Windows",
                    category="pe_exe", extension=".exe")
    rep = AnalysisReport(sample=sample)
    rep.meta = {"tool": "ADAPT", "analysis_id": "20261207-221500-invoice", "started": "2026-12-07T22:15:00",
                "finished": "2026-12-07T22:19:10", "host": _plain(host)}
    if analysis_host is not None:
        rep.meta["analysis_host"] = _plain(analysis_host)
    rep.dynamic = {}
    if vm is not None:
        rep.dynamic["vm"] = copy.deepcopy(vm)
    if execution is not None:
        rep.dynamic["execution"] = copy.deepcopy(execution)
    return rep


def render(rep: AnalysisReport, out: Path, cfg=None) -> Rendered:
    """Write report.html, report.json and summary.json like the pipeline's reporting phase."""
    cfg = cfg or report_config()
    ctx = fx.make_ctx(rep, out, cfg)
    decision = VMDecision(False, "auto", WindowsSandboxProvider(cfg), reason=f"{SENTINEL} reason",
                          hint=f"{SENTINEL} hint")
    ctx.shared["vm_decision"] = decision  # set by the pipeline; must never reach any output
    with captured_plugin_logs() as records, no_processes():
        written = list(HtmlReport(cfg).write(ctx)) + list(JsonReport(cfg).write(ctx))
    text = (out / "report.html").read_text(encoding="utf-8")
    warnings = [r.getMessage() for r in records if r.levelno >= logging.WARNING]
    return Rendered(ctx, text, warnings, written, decision)


def rows_of(fragment: str) -> list[tuple[str, str]]:
    """(key, value) of every key/value table row in an HTML fragment, unescaped."""
    return [(html.unescape(k), html.unescape(v)) for k, v in ROW_RE.findall(fragment)]


def tr(key: str, value: str) -> str:
    """A key/value row exactly as the template writes it (escaped)."""
    return f"<tr><th>{escape(key)}</th><td>{escape(value)}</td></tr>"


def vm_block(text: str) -> str:
    """HTML between the Disposable VM heading of the overview and the following Execution heading."""
    start = text.index(VM_HEADING) + len(VM_HEADING)
    return text[start:text.index("<h3>Execution</h3>", start)]


def env_block(text: str) -> str:
    """HTML of the overview's Environment block (up to the Disposable VM or Execution heading)."""
    start = text.index("<h3>Environment</h3>") + len("<h3>Environment</h3>")
    ends = [i for i in (text.find(VM_HEADING, start), text.find("<h3>Execution</h3>", start)) if i >= 0]
    return text[start:min(ends)]


def all_keys(data: Any):
    """Every dict key anywhere in a JSON document."""
    if isinstance(data, dict):
        for key, value in data.items():
            yield key
            yield from all_keys(value)
    elif isinstance(data, list):
        for value in data:
            yield from all_keys(value)


class _ReportTest(unittest.TestCase):
    def out_dir(self) -> Path:
        out = fx.temp_dir("vm_")
        self.addCleanup(fx.cleanup, out)
        return out

    def render(self, rep: AnalysisReport) -> Rendered:
        result = render(rep, self.out_dir())
        self.assertEqual(result.warnings, [], "the report plugins logged warnings")
        return result

    def assert_safe_page(self, text: str) -> None:
        for bad in fx.FORBIDDEN_RAW:
            self.assertNotIn(bad, text)
        inspected = fx.inspect_html(text)
        self.assertEqual(inspected.problems, [])
        self.assertEqual(len(inspected.scripts), 1, "only the template script is allowed")
        self.assertEqual(text.lower().count("<script"), 1)
        self.assertEqual(text.lower().count("</script"), 1)

    def assert_no_vm_block(self, text: str) -> None:
        self.assertNotIn(VM_HEADING, text)
        self.assertNotIn("VM discarded", text)
        self.assertNotIn("Analysis computer", text)


# ============================================================================= report.html - Disposable VM
class HtmlDisposableVmTests(_ReportTest):
    """The overview's Disposable VM block and the Environment rows that belong to it."""

    def test_completed_run_rows_in_order(self):
        result = self.render(vm_report(VM_DONE, execution=EXECUTION))
        text = result.text
        self.assertEqual(text.count(VM_HEADING), 1)
        self.assertLess(text.index("<h3>Environment</h3>"), text.index(VM_HEADING))
        self.assertLess(text.index(VM_HEADING), text.index("<h3>Execution</h3>"))
        block = vm_block(text)
        self.assertEqual(rows_of(block), VM_DONE_ROWS)
        for key, value in VM_DONE_ROWS:
            self.assertIn(tr(key, value), block)
        self.assertIn(RAW_VM_BLOCK, text)  # the raw data of dynamic.vm is listed under Dynamic analysis too
        self.assert_safe_page(text)

    def test_completed_run_environment_marks_the_sandbox_and_names_the_analysis_computer(self):
        text = self.render(vm_report(VM_DONE, execution=EXECUTION)).text
        env = rows_of(env_block(text))
        self.assertEqual(env[:2], [("Isolation", "Windows Sandbox (disposable VM)"),
                                   ("Analysis computer", f"ANALYST-WS01 (physical host) - {STATIC_WORK}")])
        env = dict(env)
        self.assertEqual(env["Host name"], "8F3C2A1B-SANDBOX")
        self.assertEqual(env["User"], "WDAGUtilityAccount")
        self.assertEqual(env["Administrator"], "yes")
        self.assertEqual(env["Sysmon"], "running")
        # the execution itself is still reported after the VM block
        execution = dict(rows_of(text[text.index("<h3>Execution</h3>"):text.index("<h3>Analysis</h3>")]))
        self.assertEqual(execution["Root PID"], "4242")
        self.assertEqual(execution["Exit reason"], "timeout")

    def test_failed_run_shows_the_message_the_hint_and_the_dangerous_states(self):
        text = self.render(vm_report(VM_BOOT_TIMEOUT, host=PHYSICAL, analysis_host=None)).text
        block = vm_block(text)
        self.assertEqual(rows_of(block), VM_BOOT_TIMEOUT_ROWS)
        self.assertIn("<td>Increase vm.boot_timeout (Settings &gt; Virtual machine) or close other programs.</td>",
                      block)
        self.assertNotIn("Time in the VM", block)  # run_seconds 0 -> no row
        env = rows_of(env_block(text))
        self.assertEqual(env[0], ("Isolation", "Physical host"))
        self.assertNotIn("Analysis computer", dict(env))  # the VM never reported back
        self.assert_safe_page(text)

    def test_unavailable_run_shows_the_reason_and_how_to_fix_only(self):
        text = self.render(vm_report(VM_UNAVAILABLE, host=PHYSICAL, analysis_host=None,
                                     execution=SKIPPED_EXECUTION)).text
        block = vm_block(text)
        self.assertEqual(rows_of(block), VM_UNAVAILABLE_ROWS)
        for absent in ("Networking", "Memory", "Start-up time", "Results imported", "VM discarded"):
            self.assertNotIn(f"<th>{absent}</th>", block)
        self.assertEqual(rows_of(env_block(text))[0], ("Isolation", "Physical host"))
        self.assertIn(f"Dynamic analysis was skipped: {escape(SKIPPED_EXECUTION['reason'])}", text)
        self.assert_safe_page(text)

    def test_unavailable_without_message(self):
        vm = {"provider": "windows_sandbox", "title": "Windows Sandbox", "mode": "auto", "state": "unavailable",
              "ok": False, "stopped": False, "networking": True}
        rows = rows_of(vm_block(self.render(vm_report(vm, host=PHYSICAL, analysis_host=None)).text))
        self.assertEqual(rows, [("Provider", "Windows Sandbox"), ("Mode", "auto (disposable VM when available)"),
                                ("Result", "not used (not available)")])

    def test_mode_texts(self):
        cases = [("auto", "auto (disposable VM when available)"), ("always", "always (disposable VM only)"),
                 ("never", "never (this machine)"), ("custom-mode", "custom-mode")]
        for mode, expected in cases:
            with self.subTest(mode=mode):
                rows = dict(rows_of(vm_block(self.render(vm_report(dict(VM_DONE, mode=mode))).text)))
                self.assertEqual(rows["Mode"], expected)
        rows = dict(rows_of(vm_block(self.render(vm_report(dict(VM_DONE, mode=""))).text)))
        self.assertNotIn("Mode", rows)  # empty values are left out

    def test_completed_with_a_note_and_without_title(self):
        vm = dict(VM_DONE, title="", state="done_with_warnings", message="2 files were too large to import",
                  networking=True)
        rows = dict(rows_of(vm_block(self.render(vm_report(vm)).text)))
        self.assertEqual(rows["Provider"], "windows_sandbox")  # falls back to the provider name
        self.assertEqual(rows["Result"], "completed - 2 files were too large to import")
        self.assertEqual(rows["Networking"], "ON - the sample had internet access")

    def test_imported_results_details(self):
        skipped = [{"path": f"C:\\big\\file{i}.bin", "reason": "too large"} for i in range(3)]
        cases = [
            ({"files_copied": 3, "bytes_copied": 512, "files_neutralised": 0, "skipped": skipped,
              "paths_cleared": 1}, "3 file(s), 512 B; 3 skipped; 1 unsafe path(s) removed"),
            ({"files_copied": 200, "bytes_copied": 5 * 1024 ** 3, "skipped": skipped + [
                {"reason": "more skipped", "count": 57}]}, "200 file(s), 5.0 GB; 3+ skipped"),
            ({}, "0 file(s), 0 B"),
        ]
        for imported, expected in cases:
            with self.subTest(imported=imported):
                rows = dict(rows_of(vm_block(self.render(vm_report(dict(VM_DONE, imported=imported))).text)))
                self.assertEqual(rows["Results imported"], expected)

    def test_malformed_values_do_not_break_the_report(self):
        vm = {"provider": ["x"], "title": None, "mode": None, "state": {"nested": 1}, "ok": "yes",
              "message": "line 1\n\tline 2   " + "x" * 600, "networking": "", "memory_mb": "lots",
              "boot_seconds": float("inf"), "run_seconds": float("nan"), "stopped": None,
              "sysmon": "installed", "defender": ["off"], "imported": "everything", "hint": None}
        result = self.render(vm_report(vm, host=PHYSICAL, analysis_host="junk"))
        rows = dict(rows_of(vm_block(result.text)))
        self.assertEqual(rows["Provider"], "['x']")
        self.assertTrue(rows["Result"].startswith("completed - line 1 line 2 xxx"), rows["Result"])
        self.assertTrue(rows["Result"].endswith("..."), rows["Result"])
        self.assertLessEqual(len(rows["Result"]), len("completed - ") + 500)
        self.assertEqual(rows["Networking"], "off (no network access)")
        self.assertEqual(rows["Results imported"], "none")
        self.assertEqual(rows["VM discarded"], NOT_DISCARDED)
        for absent in ("Mode", "Memory", "Start-up time", "Time in the VM", "Sysmon in the VM",
                       "Defender in the VM", "How to fix"):
            self.assertNotIn(absent, rows)
        self.assertNotIn("Analysis computer", dict(rows_of(env_block(result.text))))
        self.assertNotIn("section could not be rendered", result.text)
        self.assert_safe_page(result.text)

    def test_analysis_computer_row(self):
        cases = [
            (PHYSICAL, f"ANALYST-WS01 (physical host) - {STATIC_WORK}"),
            (LAB_VM, f"LAB-VM (virtual machine (VMware)) - {STATIC_WORK}"),
            ({"hostname": "HV-HOST", "is_vm": True, "vm_type": ""},
             f"HV-HOST (virtual machine (unknown)) - {STATIC_WORK}"),
            ({"is_vm": False}, f"physical host - {STATIC_WORK}"),
            ({"hostname": "  ANALYST\n  WS02 "}, f"ANALYST WS02 (physical host) - {STATIC_WORK}"),
            ({}, None), ("junk", None), (["ANALYST-WS01"], None), (None, None),
        ]
        for analysis_host, expected in cases:
            with self.subTest(analysis_host=analysis_host):
                env = dict(rows_of(env_block(self.render(vm_report(VM_DONE, analysis_host=analysis_host)).text)))
                self.assertEqual(env.get("Analysis computer"), expected)
                self.assertEqual(env["Isolation"], "Windows Sandbox (disposable VM)")

    def test_isolation_row(self):
        cases = [(SANDBOX_HOST, "Windows Sandbox (disposable VM)"), (LAB_VM, "Virtual machine (VMware)"),
                 ({"hostname": "VM", "is_vm": True}, "Virtual machine (unknown)"), (PHYSICAL, "Physical host")]
        for host, expected in cases:
            with self.subTest(host=host):
                env = rows_of(env_block(self.render(vm_report(VM_DONE, host=host, analysis_host=None)).text))
                self.assertEqual(env[0], ("Isolation", expected))

    def test_report_without_vm_data_is_unchanged(self):
        cases = {"static analysis only": {}, "dynamic analysis on this computer": {"execution": EXECUTION},
                 "dynamic analysis skipped": {"execution": SKIPPED_EXECUTION}}
        for name, dynamic in cases.items():
            with self.subTest(case=name):
                rep = vm_report(None, host=PHYSICAL, analysis_host=None)
                rep.dynamic = copy.deepcopy(dynamic)
                text = self.render(rep).text
                self.assert_no_vm_block(text)
                self.assertNotIn(RAW_VM_BLOCK, text)
                self.assertIn("<h3>Environment</h3>", text)
                self.assertIn("<h3>Execution</h3>", text)
                env = rows_of(env_block(text))
                self.assertEqual(env[:2], [("Isolation", "Physical host"), ("Administrator", "no")])
                self.assert_safe_page(text)

    def test_empty_or_malformed_vm_data_has_no_block(self):
        for value in ({}, None, "junk", ["state", "done"], 0, False):
            with self.subTest(vm=value):
                rep = vm_report(None, host=PHYSICAL, analysis_host=None)
                rep.dynamic = {"vm": copy.deepcopy(value)}
                text = self.render(rep).text
                self.assert_no_vm_block(text)
                self.assertIn(RAW_VM_BLOCK, text)  # the raw value is still shown under Dynamic analysis
                self.assert_safe_page(text)

    def test_static_report_of_a_sandbox_host_without_vm_data(self):
        # e.g. ADAPT started by hand inside Windows Sandbox: isolation is shown, no Disposable VM block
        text = self.render(vm_report(None, host=SANDBOX_HOST, analysis_host=None)).text
        self.assert_no_vm_block(text)
        self.assertEqual(rows_of(env_block(text))[0], ("Isolation", "Windows Sandbox (disposable VM)"))


# ============================================================================= report.html - escaping
class HtmlVmEscapingTests(_ReportTest):
    """Values reported by the VM are untrusted: everything is escaped, nothing is interpreted."""

    def test_guest_controlled_vm_values_are_escaped(self):
        vm = dict(VM_BOOT_TIMEOUT, title=fx.XSS_SVG, mode=fx.XSS_ATTR, state="<b>boot</b>", message=fx.XSS_SCRIPT,
                  hint=fx.XSS_IMG, sysmon={"requested": True, "installed": False, "message": fx.XSS_STYLE},
                  defender={"requested": True, "message": fx.XSS_TEXTAREA},
                  imported={"files_copied": 1, "bytes_copied": 10,
                            "skipped": [{"path": fx.XSS_COMMENT, "reason": fx.XSS_TEMPLATE}]})
        expected = [
            ("Provider", fx.XSS_SVG),
            ("Mode", fx.XSS_ATTR),
            ("Result", f"failed (<b>boot</b>): {fx.XSS_SCRIPT}"),
            ("Networking", "ON - the sample had internet access"),
            ("Memory", "8192 MB"),
            ("Start-up time", "4 min 0 s"),
            ("Sysmon in the VM", fx.XSS_STYLE),
            ("Defender in the VM", fx.XSS_TEXTAREA),
            ("Results imported", "1 file(s), 10 B; 1 skipped"),
            ("VM discarded", NOT_DISCARDED),
            ("How to fix", fx.XSS_IMG),
        ]
        text = self.render(vm_report(vm, host=PHYSICAL, analysis_host=None)).text
        block = vm_block(text)
        self.assertEqual(rows_of(block), expected)
        for key, value in expected:
            self.assertIn(tr(key, value), block)  # escaped exactly once
        self.assertNotIn("<b>boot</b>", text)
        self.assertNotIn("49SSTI", text)  # template syntax in data is not evaluated
        self.assert_safe_page(text)

    def test_guest_controlled_host_values_are_escaped(self):
        host = dict(SANDBOX_HOST.to_dict(), hostname=fx.XSS_IMG, username=fx.XSS_SCRIPT, os_version=fx.XSS_SVG,
                    vm_indicators=[fx.XSS_COMMENT, fx.XSS_STYLE])
        analysis_host = dict(PHYSICAL.to_dict(), hostname=fx.XSS_ATTR)
        text = self.render(vm_report(VM_DONE, host=host, analysis_host=analysis_host)).text
        block = env_block(text)
        expected = {"Isolation": "Windows Sandbox (disposable VM)",
                    "Analysis computer": f"{fx.XSS_ATTR} (physical host) - {STATIC_WORK}",
                    "Host name": fx.XSS_IMG, "User": fx.XSS_SCRIPT, "OS": f"Windows {fx.XSS_SVG}",
                    "VM indicators": f"{fx.XSS_COMMENT}, {fx.XSS_STYLE}"}
        env = dict(rows_of(block))
        for key, value in expected.items():
            self.assertEqual(env[key], value)
            self.assertIn(tr(key, value), block)
        self.assert_safe_page(text)


# ============================================================================= report.json / summary.json
class JsonVmReportTests(_ReportTest):
    """report.json keeps the VM data verbatim; pipeline internals (ctx.shared) never leak."""

    def test_report_json_keeps_the_vm_data_and_both_hosts(self):
        for name, vm in (("completed", VM_DONE), ("failed", VM_BOOT_TIMEOUT), ("unavailable", VM_UNAVAILABLE)):
            with self.subTest(run=name):
                out = self.out_dir()
                render(vm_report(vm, execution=EXECUTION), out)
                data = json.loads((out / "report.json").read_text(encoding="utf-8"))
                self.assertEqual(data["dynamic"]["vm"], vm)
                self.assertEqual(data["dynamic"]["execution"], EXECUTION)
                self.assertEqual(data["meta"]["host"], SANDBOX_HOST.to_dict())
                self.assertEqual(data["meta"]["analysis_host"], PHYSICAL.to_dict())
                summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
                self.assertEqual(summary["sample"]["sha256"], fx.SHA256)

    def test_ctx_shared_vm_decision_never_leaks(self):
        out = self.out_dir()
        result = render(vm_report(VM_BOOT_TIMEOUT), out)
        self.assertEqual(result.written, [str(out / "report.html"), str(out / "report.json"),
                                          str(out / "summary.json")])
        for name in ("report.json", "summary.json"):
            with self.subTest(file=name):
                raw = (out / name).read_text(encoding="utf-8")
                self.assertNotIn(SENTINEL, raw)
                self.assertNotIn("VMDecision", raw)
                self.assertNotIn("WindowsSandboxProvider", raw)
                keys = set(all_keys(json.loads(raw)))
                self.assertNotIn("vm_decision", keys)
                self.assertNotIn("shared", keys)
                self.assertNotIn("html_report", keys)  # another ctx.shared entry
        self.assertNotIn(SENTINEL, result.text)
        self.assertNotIn("VMDecision", result.text)
        # no other file (the empty artifacts/ folder is created by AnalysisContext, not by the reporters)
        files = sorted(p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file())
        self.assertEqual(files, ["report.html", "report.json", "summary.json"])
        # the pipeline's object is left alone
        self.assertIs(result.ctx.shared["vm_decision"], result.decision)
        self.assertEqual(result.decision.reason, f"{SENTINEL} reason")
        self.assertEqual(result.ctx.shared["html_report"], str(out / "report.html"))

    def test_report_reloaded_from_report_json_renders_the_same_vm_block(self):
        for name, vm in (("completed", VM_DONE), ("failed", VM_BOOT_TIMEOUT), ("unavailable", VM_UNAVAILABLE)):
            with self.subTest(run=name):
                out = self.out_dir()
                first = render(vm_report(vm, execution=EXECUTION), out)
                loaded = AnalysisReport.load(out / "report.json")
                self.assertEqual(loaded.dynamic["vm"], vm)
                self.assertEqual(loaded.meta["host"], SANDBOX_HOST.to_dict())
                self.assertEqual(loaded.meta["analysis_host"], PHYSICAL.to_dict())
                second = self.render(loaded)
                self.assertEqual(vm_block(second.text), vm_block(first.text))
                self.assertEqual(env_block(second.text), env_block(first.text))

    def test_report_json_of_a_normal_report_has_no_vm_keys(self):
        out = self.out_dir()
        render(vm_report(None, host=PHYSICAL, analysis_host=None, execution=EXECUTION), out)
        data = json.loads((out / "report.json").read_text(encoding="utf-8"))
        self.assertNotIn("vm", data["dynamic"])
        self.assertNotIn("analysis_host", data["meta"])
        self.assertEqual(data["meta"]["host"], PHYSICAL.to_dict())
        self.assertNotIn("vm_decision", set(all_keys(data)))


if __name__ == "__main__":
    unittest.main()
