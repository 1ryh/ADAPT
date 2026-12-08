"""Offscreen tests of the disposable-VM (Windows Sandbox) parts of the GUI.

Covers:

* ``SettingsDialog`` "Virtual machine" tab: the background availability check (``adapt.core.vm.
  availability_summary`` is ALWAYS patched - no real Windows Sandbox check runs), status label text and
  role, the "Copy enable command" button, "Check again" with the unsaved values of the page, a failing
  check, the ``vm.*`` editors and their choices, ``apply_to_config()`` / ``save()``, the networking
  confirmation (offscreen ``ask_yes_no`` answers "no") and ``_vm_check_config()``.
* ``vm_status_text()`` for available / not enabled / restart needed / no Windows Sandbox / unknown
  provider / malformed input, and ``VM_MODE_TITLES``.
* ``OptionsPanel`` (main window): the "Run samples in" combo, the host label for every combination of
  vm.mode, environment (physical host / VM / unknown) and availability, ``uses_vm()``,
  ``build_options().vm_mode`` and vm.mode values read from the configuration.
* worker: ``_vm_note()``, ``ConfirmRequest.vm_note`` and ``PipelineThread._confirm`` handing the note to
  the GUI (the thread is never started).
* ``PhysicalHostDialog`` / ``ask_physical_host`` with a VM note (offscreen the answer is always "skip").
* ``ReportView`` overview: the "Disposable VM" section, the Host isolation / analysis computer rows and
  the highlighted (warning colour) rows; normal reports without ``dynamic.vm`` are unchanged.

Nothing is executed and no modal dialog is shown. Run:

    .venv\\Scripts\\python.exe -m unittest tests.gui.test_gui_vm -v
"""

from __future__ import annotations

import contextlib
import copy
import os
import sys
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _gui_support as S  # noqa: E402  - must be imported before anything from adapt

from PySide6.QtCore import Qt  # noqa: E402
from PySide6.QtWidgets import QCheckBox, QComboBox, QSpinBox  # noqa: E402

APP = S.app()

from adapt.core import vm as core_vm  # noqa: E402
from adapt.core.config import Config  # noqa: E402
from adapt.core.environment import EnvironmentInfo  # noqa: E402
from adapt.core.vm import VM_MODES, VMDecision  # noqa: E402
from adapt.core.vm.windows_sandbox import ENABLE_COMMAND, ENABLE_HINT, WindowsSandboxProvider  # noqa: E402
from adapt.gui import theme, widgets  # noqa: E402
from adapt.gui.dialogs import PhysicalHostDialog, ask_physical_host  # noqa: E402
from adapt.gui.main_window import OptionsPanel  # noqa: E402
from adapt.gui.report_view import ReportView  # noqa: E402
from adapt.gui.settings_dialog import VM_MODE_TITLES, SettingsDialog, vm_status_text  # noqa: E402
from adapt.gui.worker import ANSWER_EXECUTE, ANSWER_SKIP, ConfirmRequest, PipelineThread, _vm_note  # noqa: E402

CHECK_TIMEOUT = 10.0
ELLIPSIS = "\u2026"

# ----------------------------------------------------------------------------- texts (from the sources)
NOT_ENABLED_REASON = "Windows Sandbox is not enabled on this computer"
RESTART_REASON = "Windows Sandbox is enabled but Windows has not been restarted yet"
RESTART_HINT = "Restart Windows to finish enabling Windows Sandbox."
EDITION_REASON = ("this edition of Windows has no Windows Sandbox (it needs Windows 10/11 Pro, Enterprise or "
                  "Education with virtualization enabled)")
UNKNOWN_PROVIDER_REASON = "unknown VM provider 'hyperv' (available: windows_sandbox)"

SETTINGS_CHECKING = f"Checking whether the disposable VM is available{ELLIPSIS}"
SETTINGS_AVAILABLE = ("Windows Sandbox is available: samples can run in a disposable VM that is discarded after "
                      "each run. Networking is off.")
SETTINGS_AVAILABLE_NET = ("Windows Sandbox is available: samples can run in a disposable VM that is discarded after "
                          "each run. Networking is ON - samples can reach the internet and your network.")
SETTINGS_NOT_ENABLED = f"Windows Sandbox cannot be used: {NOT_ENABLED_REASON}.\n{ENABLE_HINT}"
COPIED_MESSAGE = ("Command copied - paste it into PowerShell started with 'Run as administrator', then restart "
                  "Windows.")

PANEL_CHECKING = f"Checking whether Windows Sandbox is available{ELLIPSIS}"
PANEL_AVAILABLE = ("Samples run in a disposable Windows Sandbox (no network access) that is discarded afterwards - "
                   "nothing is executed on this computer.")
PANEL_AVAILABLE_NET = ("Samples run in a disposable Windows Sandbox that is discarded afterwards. Networking is ON: "
                       "samples can reach the internet and your network.")
PHYSICAL_TEXT = ("Physical host (no VM detected): you will be asked to confirm before any sample is executed on "
                 "this computer. Static analysis is always safe.")
ALLOW_PHYSICAL_TEXT = ("PHYSICAL HOST and dynamic.allow_physical_host is enabled: samples WILL be executed on this "
                       "computer without asking.")

VM_KEYS = ["vm.adapt_dir", "vm.boot_timeout", "vm.disable_guest_defender", "vm.extra_seconds", "vm.install_sysmon",
           "vm.keep_files", "vm.max_import_mb", "vm.max_output_mb", "vm.memory_mb", "vm.mode", "vm.networking",
           "vm.protected_client", "vm.provider"]

# ----------------------------------------------------------------------------- environments
PHYSICAL = EnvironmentInfo(hostname="ANALYST-WS01", username="analyst", os_name="Windows", os_version="10.0.26100",
                           architecture="AMD64", is_admin=False, is_vm=False)
LAB_VM = EnvironmentInfo(hostname="LAB-VM", username="analyst", os_name="Windows", os_version="10.0.19045",
                         is_vm=True, vm_type="VMware")
SANDBOX_HOST = EnvironmentInfo(hostname="8F3C2A1B-SANDBOX", username="WDAGUtilityAccount", os_name="Windows",
                               os_version="10.0.22631", architecture="AMD64", is_admin=True, is_vm=True,
                               vm_type="Windows Sandbox", is_windows_sandbox=True)


def summary(available: bool, *, reason: str = "", hint: str = "", networking: bool = False,
            title: str = "Windows Sandbox", provider: str = "windows_sandbox", mode: str = "auto",
            feature_state: str = "disabled", enable_command: str = ENABLE_COMMAND) -> dict:
    """Canned result of :func:`adapt.core.vm.availability_summary` (same keys as the real one)."""
    return {"available": available, "reason": reason, "hint": hint,
            "details": {"enable_command": enable_command, "launcher": "", "wsb_cli": "",
                        "wsb_association": False, "feature_state": feature_state},
            "provider": provider, "title": title, "mode": mode, "networking": networking, "build_error": ""}


AVAILABLE = summary(True, feature_state="enabled")
NOT_ENABLED = summary(False, reason=NOT_ENABLED_REASON, hint=ENABLE_HINT)
RESTART_NEEDED = summary(False, reason=RESTART_REASON, hint=RESTART_HINT, feature_state="enabled")
NO_SANDBOX_EDITION = summary(False, reason=EDITION_REASON, feature_state="absent")
UNKNOWN_PROVIDER = {"provider": "hyperv", "title": "hyperv", "available": False, "reason": UNKNOWN_PROVIDER_REASON,
                    "hint": "", "details": {}, "mode": "auto", "networking": False, "build_error": ""}

# ----------------------------------------------------------------------------- report.dynamic["vm"] samples
VM_DONE = {"provider": "windows_sandbox", "title": "Windows Sandbox", "mode": "auto", "networking": False,
           "memory_mb": 4096, "state": "done", "ok": True, "message": "", "boot_seconds": 41.2,
           "run_seconds": 95.0, "stopped": True,
           "sysmon": {"requested": True, "installed": True, "message": ""},
           "defender": {"requested": True, "message": "real-time protection turned off inside the VM"},
           "imported": {"files_copied": 12, "bytes_copied": 345678, "files_neutralised": 2, "skipped": [],
                        "paths_cleared": 0}}
VM_DONE_ROWS = [
    ("Provider", "Windows Sandbox", None),
    ("Mode", "auto (disposable VM when available)", None),
    ("Result", "completed", None),
    ("Networking", "off (no network access)", None),
    ("Memory", "4096 MB", None),
    ("Start-up time", "41.2 s", None),
    ("Time in the VM", "1 min 35 s", None),
    ("Sysmon in the VM", "installed", None),
    ("Defender in the VM", "real-time protection turned off inside the VM", None),
    ("Results imported", "12 file(s), 337.6 KB; 2 saved with an .infected extension", None),
    ("VM discarded", "yes", None),
]
VM_BOOT_TIMEOUT = {"provider": "windows_sandbox", "title": "Windows Sandbox", "mode": "always", "networking": True,
                   "memory_mb": 8192, "state": "boot_timeout", "ok": False,
                   "message": "the ADAPT agent in the VM did not report within 240 s", "boot_seconds": 240.0,
                   "run_seconds": 0, "stopped": False, "imported": None,
                   "hint": "Increase vm.boot_timeout (Settings > Virtual machine) or close other programs."}
VM_UNAVAILABLE = {"provider": "windows_sandbox", "title": "Windows Sandbox", "mode": "always", "state": "unavailable",
                  "ok": False, "message": NOT_ENABLED_REASON, "hint": ENABLE_HINT, "imported": None}


class _NoPlugins:
    """Plugin manager stand-in that is already 'discovered' and has no plugins (no discovery thread)."""

    _discovered = True
    load_errors: list = []

    def __init__(self, config):
        self.config = config

    def all_records(self):
        return []


@contextlib.contextmanager
def no_subprocess():
    """Fail loudly if anything tries to start a process (PowerShell, WindowsSandbox.exe, ...)."""
    boom = AssertionError("a test tried to start a process")
    with mock.patch("subprocess.Popen", side_effect=boom), mock.patch("subprocess.run", side_effect=boom), \
            mock.patch("os.startfile", side_effect=boom, create=True):
        yield


def setUpModule():  # noqa: N802
    os.makedirs(S.WORK, exist_ok=True)  # another GUI module of the same process may have removed it
    S.reset_config()


def tearDownModule():  # noqa: N802
    theme.apply_theme(APP, "dark")
    S.cleanup()


def write_vm_yaml(mode_text: str) -> None:
    """Fresh temp user config with ``vm:\\n  mode: <mode_text>`` appended (exactly as a user would type it)."""
    S.reset_config()
    with open(S.CONFIG_FILE, "a", encoding="utf-8") as fh:
        fh.write(f"vm:\n  mode: {mode_text}\n")


# ============================================================================= settings dialog
class SettingsVmTabTests(unittest.TestCase):
    """Virtual machine tab of the settings dialog (the availability check is always mocked)."""

    def setUp(self):
        S.reset_config()
        self.cfg = S.config()

    def tearDown(self):
        S.reset_config()

    def make(self, status=AVAILABLE, *, side_effect=None):
        """Dialog whose initial VM check has finished; returns (dialog, availability_summary mock)."""
        check = mock.MagicMock(name="availability_summary", return_value=status, side_effect=side_effect)
        patcher = mock.patch("adapt.core.vm.availability_summary", check)
        patcher.start()
        self.addCleanup(patcher.stop)
        with self.assertNoLogs("adapt.gui.tasks", level="ERROR"):  # a failing callback is only logged
            dlg = SettingsDialog(self.cfg, plugin_manager=_NoPlugins(self.cfg), tool_results={"_": {}})
            self.addCleanup(self._dispose, dlg)  # runs before patcher.stop
            self.assertTrue(S.wait_until(lambda: not dlg._vm_checking, CHECK_TIMEOUT), "VM check did not finish")
        return dlg, check

    def wait_check(self, dlg):
        with self.assertNoLogs("adapt.gui.tasks", level="ERROR"):
            self.assertTrue(S.wait_until(lambda: not dlg._vm_checking, CHECK_TIMEOUT), "VM check did not finish")

    @staticmethod
    def _dispose(dlg):
        S.wait_until(lambda: not dlg._vm_checking, CHECK_TIMEOUT)
        dlg.deleteLater()
        S.process(20)

    def assert_status(self, dlg, text, role, command):
        self.assertEqual(dlg.vm_status_label.text(), text)
        self.assertEqual(dlg.vm_status_label.objectName(), role)
        self.assertEqual(dlg.vm_copy_button.isHidden(), not command)
        # the property is never set before the first successful check (None = no command, like "")
        self.assertEqual(dlg.vm_copy_button.property("command") or "", command)
        self.assertTrue(dlg.vm_check_button.isEnabled())
        self.assertFalse(dlg._vm_checking)

    # ------------------------------------------------------------ status of the initial check
    def test_tab_exists_and_initial_check_gets_a_copy_of_the_config(self):
        dlg, check = self.make(AVAILABLE)
        self.assertIn("Virtual machine", dlg.tab_names())
        self.assertIn("Virtual machine", SettingsDialog.TAB_NAMES)
        self.assertTrue(dlg.select_tab("virtual machine"))
        self.assertEqual(dlg.tabs.tabText(dlg.tabs.currentIndex()), "Virtual machine")
        check.assert_called_once()
        (passed,), kwargs = check.call_args
        self.assertEqual(kwargs, {"refresh": False})
        self.assertIsInstance(passed, Config)
        self.assertIsNot(passed, self.cfg)
        self.assertEqual(passed.get("vm.mode"), "auto")
        self.assertEqual(passed.get("vm.provider"), "windows_sandbox")
        self.assertIs(passed.get("vm.networking"), False)

    def test_available_status_is_muted_and_offers_no_command(self):
        dlg, _check = self.make(AVAILABLE)
        self.assert_status(dlg, SETTINGS_AVAILABLE, "mutedLabel", "")
        self.assertEqual(dlg.vm_status, AVAILABLE)
        self.assertIsNot(dlg.vm_status, AVAILABLE)  # the dialog keeps its own copy

    def test_available_with_networking_on_is_a_warning(self):
        dlg, _check = self.make(summary(True, networking=True, feature_state="enabled"))
        self.assert_status(dlg, SETTINGS_AVAILABLE_NET, "warningLabel", "")

    def test_not_enabled_shows_reason_hint_and_the_copy_button(self):
        dlg, _check = self.make(NOT_ENABLED)
        self.assert_status(dlg, SETTINGS_NOT_ENABLED, "warningLabel", ENABLE_COMMAND)
        self.assertEqual(dlg.vm_status, NOT_ENABLED)

    def test_copy_button_copies_the_enable_command(self):
        dlg, _check = self.make(NOT_ENABLED)
        with mock.patch("adapt.gui.settings_dialog.copy_to_clipboard") as copy_mock:
            dlg.vm_copy_button.click()
        copy_mock.assert_called_once_with(ENABLE_COMMAND)
        self.assertEqual(dlg.message_label.text(), COPIED_MESSAGE)

    def test_copy_without_a_command_does_nothing(self):
        dlg, _check = self.make(RESTART_NEEDED)
        before = dlg.message_label.text()
        with mock.patch("adapt.gui.settings_dialog.copy_to_clipboard") as copy_mock:
            dlg._copy_vm_enable_command()
        copy_mock.assert_not_called()
        self.assertEqual(dlg.message_label.text(), before)

    def test_restart_needed_shows_the_hint_but_no_command(self):
        dlg, _check = self.make(RESTART_NEEDED)
        self.assert_status(dlg, f"Windows Sandbox cannot be used: {RESTART_REASON}.\n{RESTART_HINT}",
                           "warningLabel", "")

    def test_windows_edition_without_sandbox_has_no_hint_line(self):
        dlg, _check = self.make(NO_SANDBOX_EDITION)
        self.assert_status(dlg, f"Windows Sandbox cannot be used: {EDITION_REASON}.", "warningLabel", "")

    def test_unknown_provider_uses_the_provider_name_as_title(self):
        dlg, _check = self.make(UNKNOWN_PROVIDER)
        self.assert_status(dlg, f"hyperv cannot be used: {UNKNOWN_PROVIDER_REASON}.", "warningLabel", "")

    def test_non_dict_result_is_treated_as_not_available(self):
        dlg, _check = self.make(None)
        self.assert_status(dlg, "Windows Sandbox cannot be used: not available.", "warningLabel", "")
        self.assertEqual(dlg.vm_status, {})

    def test_failed_check_shows_the_error(self):
        dlg, _check = self.make(side_effect=RuntimeError("PowerShell timed out"))
        self.assert_status(dlg, "Could not check the disposable VM: RuntimeError: PowerShell timed out",
                           "warningLabel", "")
        self.assertIsNone(dlg.vm_status)

    def test_failed_recheck_hides_the_copy_button_and_a_later_check_recovers(self):
        dlg, check = self.make(NOT_ENABLED)
        self.assertFalse(dlg.vm_copy_button.isHidden())
        check.side_effect = OSError("access denied")
        dlg.vm_check_button.click()
        self.wait_check(dlg)
        self.assertEqual(dlg.vm_status_label.text(), "Could not check the disposable VM: OSError: access denied")
        self.assertEqual(dlg.vm_status_label.objectName(), "warningLabel")
        self.assertTrue(dlg.vm_copy_button.isHidden())
        self.assertIsNone(dlg.vm_status)
        check.side_effect = None
        check.return_value = AVAILABLE
        dlg.vm_check_button.click()
        self.wait_check(dlg)
        self.assert_status(dlg, SETTINGS_AVAILABLE, "mutedLabel", "")
        self.assertEqual(dlg.vm_status, AVAILABLE)
        self.assertEqual(check.call_count, 3)

    # ------------------------------------------------------------ "Check again"
    def test_check_again_uses_the_unsaved_page_values_and_refreshes(self):
        dlg, check = self.make(AVAILABLE)
        check.return_value = NOT_ENABLED
        dlg.editors["vm.mode"].set_value("always")
        dlg.editors["vm.memory_mb"].set_value(6144)
        dlg.editors["vm.networking"].set_value(True)  # set_value() does not ask for confirmation
        dlg.vm_check_button.click()
        # the result is delivered through the event loop: right after the click the check is still running
        self.assertTrue(dlg._vm_checking)
        self.assertFalse(dlg.vm_check_button.isEnabled())
        self.assertEqual(dlg.vm_status_label.text(), SETTINGS_CHECKING)
        self.assertEqual(dlg.vm_status_label.objectName(), "mutedLabel")
        dlg.check_vm(refresh=True)  # ignored while a check is running
        self.wait_check(dlg)
        S.process(100)
        self.assertEqual(check.call_count, 2)
        (passed,), kwargs = check.call_args
        self.assertEqual(kwargs, {"refresh": True})
        self.assertEqual(passed.get("vm.mode"), "always")
        self.assertEqual(passed.get("vm.memory_mb"), 6144)
        self.assertIs(passed.get("vm.networking"), True)
        # the dialog's configuration is not changed by a check
        self.assertEqual(self.cfg.get("vm.mode"), "auto")
        self.assertEqual(self.cfg.get("vm.memory_mb"), 4096)
        self.assertIs(self.cfg.get("vm.networking"), False)
        self.assert_status(dlg, SETTINGS_NOT_ENABLED, "warningLabel", ENABLE_COMMAND)

    def test_check_again_reports_networking_from_the_unsaved_checkbox(self):
        def fake_summary(config, refresh=False):
            return summary(True, networking=bool(config.get("vm.networking", False)), feature_state="enabled")

        dlg, _check = self.make(side_effect=fake_summary)
        self.assert_status(dlg, SETTINGS_AVAILABLE, "mutedLabel", "")
        with mock.patch("adapt.gui.settings_dialog.ask_yes_no", return_value=True) as ask:
            dlg.editors["vm.networking"].widget.click()
        ask.assert_called_once()
        self.assertIs(dlg.editors["vm.networking"].value(), True)
        dlg.vm_check_button.click()
        self.wait_check(dlg)
        self.assert_status(dlg, SETTINGS_AVAILABLE_NET, "warningLabel", "")
        self.assertIs(self.cfg.get("vm.networking"), False)

    def test_vm_check_config_applies_only_the_vm_editors_to_a_copy(self):
        dlg, _check = self.make(AVAILABLE)
        original_timeout = self.cfg.get("dynamic.timeout")
        dlg.editors["vm.mode"].set_value("never")
        dlg.editors["vm.boot_timeout"].set_value(600)
        dlg.editors["dynamic.timeout"].set_value(int(original_timeout) + 30)
        cfg = dlg._vm_check_config()
        self.assertIsInstance(cfg, Config)
        self.assertIsNot(cfg, self.cfg)
        self.assertEqual(cfg.get("vm.mode"), "never")
        self.assertEqual(cfg.get("vm.boot_timeout"), 600)
        self.assertEqual(cfg.get("dynamic.timeout"), original_timeout)  # not a VM setting: not applied
        self.assertEqual(self.cfg.get("vm.mode"), "auto")
        self.assertEqual(self.cfg.get("vm.boot_timeout"), 240)

    # ------------------------------------------------------------ editors
    def test_vm_editors_widgets_choices_and_defaults(self):
        dlg, _check = self.make(AVAILABLE)
        self.assertEqual(sorted(k for k in dlg.editors if k.startswith("vm.")), VM_KEYS)
        for key in VM_KEYS:
            self.assertEqual(dlg._editor_tabs[key], "Virtual machine", key)
        mode = dlg.editors["vm.mode"].widget
        self.assertIsInstance(mode, QComboBox)
        self.assertEqual([(mode.itemText(i), mode.itemData(i)) for i in range(mode.count())],
                         [("Disposable VM when available", "auto"), ("Disposable VM only", "always"),
                          ("This machine (no disposable VM)", "never")])
        self.assertEqual(dlg.editors["vm.mode"].value(), "auto")
        provider = dlg.editors["vm.provider"].widget
        self.assertIsInstance(provider, QComboBox)
        self.assertEqual([(provider.itemText(i), provider.itemData(i)) for i in range(provider.count())],
                         [("Windows Sandbox", "windows_sandbox")])
        self.assertEqual(dlg.editors["vm.provider"].value(), "windows_sandbox")
        networking = dlg.editors["vm.networking"].widget
        self.assertIsInstance(networking, QCheckBox)
        self.assertFalse(networking.isChecked())
        self.assertIs(dlg.editors["vm.networking"].value(), False)
        memory = dlg.editors["vm.memory_mb"].widget
        self.assertIsInstance(memory, QSpinBox)
        self.assertEqual((memory.minimum(), memory.maximum(), memory.value()), (1024, 262144, 4096))
        boot = dlg.editors["vm.boot_timeout"].widget
        self.assertEqual((boot.minimum(), boot.maximum(), boot.value()), (30, 3600, 240))

    def test_mode_editor_round_trips_every_mode(self):
        dlg, _check = self.make(AVAILABLE)
        editor = dlg.editors["vm.mode"]
        for mode in VM_MODES:
            with self.subTest(mode=mode):
                editor.set_value(mode)
                self.assertEqual(editor.value(), mode)
                self.assertEqual(editor.widget.currentText(), VM_MODE_TITLES[mode])

    def test_apply_to_config_returns_the_changed_vm_keys(self):
        dlg, _check = self.make(AVAILABLE)
        self.assertEqual(dlg.apply_to_config(), [])  # nothing edited
        dlg.editors["vm.mode"].set_value("always")
        dlg.editors["vm.memory_mb"].set_value(6144)
        self.assertCountEqual(dlg.apply_to_config(), ["vm.mode", "vm.memory_mb"])
        self.assertEqual(self.cfg.get("vm.mode"), "always")
        self.assertEqual(self.cfg.get("vm.memory_mb"), 6144)
        self.assertEqual(dlg.apply_to_config(), [])  # already applied
        on_disk = Config()  # apply_to_config() never writes the file
        self.assertEqual(on_disk.get("vm.mode"), "auto")
        self.assertEqual(on_disk.get("vm.memory_mb"), 4096)

    def test_save_writes_the_vm_values_to_the_user_file(self):
        dlg, _check = self.make(AVAILABLE)
        emitted: list = []
        dlg.saved.connect(emitted.append)
        dlg.editors["vm.mode"].set_value("never")
        dlg.editors["vm.memory_mb"].set_value(2048)
        self.assertTrue(dlg.save())
        self.assertEqual(len(emitted), 1)
        self.assertCountEqual(emitted[0], ["vm.mode", "vm.memory_mb"])
        self.assertEqual(os.path.normcase(str(self.cfg.user_file)), os.path.normcase(S.CONFIG_FILE))
        fresh = Config()
        self.assertEqual(fresh.get("vm.mode"), "never")
        self.assertEqual(fresh.get("vm.memory_mb"), 2048)
        self.assertIs(fresh.get("vm.networking"), False)
        self.assertIs(fresh.get("analysis.dynamic"), False)  # the rest of the temp config is kept

    # ------------------------------------------------------------ networking confirmation
    def test_networking_needs_confirmation_and_offscreen_refuses(self):
        dlg, _check = self.make(AVAILABLE)
        editor = dlg.editors["vm.networking"]
        self.assertIs(widgets.ask_yes_no(None, "t", "x", default=False), False)  # offscreen: the default, no dialog
        with mock.patch("adapt.gui.settings_dialog.ask_yes_no", wraps=widgets.ask_yes_no) as ask:
            editor.widget.click()
        ask.assert_called_once()
        args, kwargs = ask.call_args
        self.assertIs(args[0], dlg)
        self.assertEqual(args[1], "Give the disposable VM internet access?")
        self.assertIn("reach the internet and your local network", args[2])
        self.assertEqual(kwargs, {"default": False})
        self.assertFalse(editor.widget.isChecked())  # refused -> unticked again
        self.assertIs(editor.value(), False)
        self.assertEqual(dlg.apply_to_config(), [])
        self.assertIs(self.cfg.get("vm.networking"), False)

    def test_confirmed_networking_sticks_and_unticking_never_asks(self):
        dlg, _check = self.make(AVAILABLE)
        editor = dlg.editors["vm.networking"]
        with mock.patch("adapt.gui.settings_dialog.ask_yes_no", return_value=True) as ask:
            editor.widget.click()
            self.assertTrue(editor.widget.isChecked())
            self.assertEqual(dlg.apply_to_config(), ["vm.networking"])
            self.assertIs(self.cfg.get("vm.networking"), True)
            editor.widget.click()  # untick: switching networking off is always allowed
            self.assertEqual(ask.call_count, 1)
        self.assertFalse(editor.widget.isChecked())
        self.assertEqual(dlg.apply_to_config(), ["vm.networking"])
        self.assertIs(self.cfg.get("vm.networking"), False)

    def test_programmatic_set_value_does_not_ask(self):
        dlg, _check = self.make(AVAILABLE)
        with mock.patch("adapt.gui.settings_dialog.ask_yes_no") as ask:
            dlg.editors["vm.networking"].set_value(True)
        ask.assert_not_called()
        self.assertIs(dlg.editors["vm.networking"].value(), True)

    # Regression: an unquoted `vm:\n  mode: off` in config.yaml is the YAML boolean False. It used to be shown
    # as an extra "False (custom)" entry instead of "This machine (no disposable VM)".
    def test_vm_mode_off_in_config_yaml_is_shown_as_this_machine(self):
        for text, expected in (("off", "never"), ("no", "never"), ("false", "never"), ("on", "always"),
                               ("yes", "always"), ("'off'", "never"), ("Required", "always")):
            with self.subTest(yaml=text):
                write_vm_yaml(text)
                self.cfg = Config()
                dlg, _check = self.make(AVAILABLE)
                combo = dlg.editors["vm.mode"].widget
                self.assertEqual(dlg.editors["vm.mode"].value(), expected)
                self.assertEqual([combo.itemData(i) for i in range(combo.count())], list(VM_MODES))
                self.assertEqual(combo.currentText(), VM_MODE_TITLES[expected])
                self.assertNotIn("(custom)", " ".join(combo.itemText(i) for i in range(combo.count())))

    def test_edited_vm_mode_replaces_a_yaml_alias(self):
        write_vm_yaml("off")
        self.cfg = Config()
        dlg, _check = self.make(AVAILABLE)
        dlg.editors["vm.mode"].set_value("always")
        self.assertIn("vm.mode", dlg.apply_to_config())
        self.assertEqual(self.cfg.get("vm.mode"), "always")

    def test_unedited_vm_mode_alias_keeps_its_meaning_when_applied(self):
        for text, expected in (("off", "never"), ("yes", "always"), ("'disabled'", "never")):
            with self.subTest(yaml=text):
                write_vm_yaml(text)
                self.cfg = Config()
                dlg, _check = self.make(AVAILABLE)
                changed = dlg.apply_to_config()
                self.assertEqual(core_vm.normalise_mode(self.cfg.get("vm.mode")), expected)
                # Regression: the alias used to be rewritten and reported as a change, which reset the
                # per-run "Run samples in" choice although nothing was edited.
                self.assertEqual(changed, [])


# ============================================================================= vm_status_text()
class VmStatusTextTests(unittest.TestCase):
    """Pure function behind the settings status label."""

    def test_available(self):
        self.assertEqual(vm_status_text(AVAILABLE), (SETTINGS_AVAILABLE, "mutedLabel", ""))

    def test_available_with_networking(self):
        self.assertEqual(vm_status_text(summary(True, networking=True)), (SETTINGS_AVAILABLE_NET, "warningLabel", ""))

    def test_not_enabled_offers_the_enable_command(self):
        self.assertEqual(vm_status_text(NOT_ENABLED), (SETTINGS_NOT_ENABLED, "warningLabel", ENABLE_COMMAND))

    def test_restart_needed_offers_no_command(self):
        self.assertEqual(vm_status_text(RESTART_NEEDED),
                         (f"Windows Sandbox cannot be used: {RESTART_REASON}.\n{RESTART_HINT}", "warningLabel", ""))

    def test_unknown_provider(self):
        self.assertEqual(vm_status_text(UNKNOWN_PROVIDER),
                         (f"hyperv cannot be used: {UNKNOWN_PROVIDER_REASON}.", "warningLabel", ""))

    def test_malformed_status(self):
        for status in (None, "junk", {}, [], 0):
            with self.subTest(status=status):
                self.assertEqual(vm_status_text(status),
                                 ("Windows Sandbox cannot be used: not available.", "warningLabel", ""))

    def test_reason_with_trailing_dot_gets_a_single_dot(self):
        text, _role, _command = vm_status_text(summary(False, reason="no hypervisor..", hint=""))
        self.assertEqual(text, "Windows Sandbox cannot be used: no hypervisor.")

    def test_blank_hint_adds_no_line(self):
        text, _role, _command = vm_status_text(summary(False, reason="no hypervisor", hint="   \n "))
        self.assertEqual(text, "Windows Sandbox cannot be used: no hypervisor.")

    def test_command_only_when_it_is_part_of_the_hint(self):
        custom = "Enable-Custom -Now"
        cases = [
            (summary(False, reason="off", hint=f"Run: {custom}", enable_command=custom), custom),
            (summary(False, reason="off", hint="Ask your administrator.", enable_command=custom), ""),
            (summary(False, reason="off", hint=f"Run: {custom}", enable_command=""), ""),
            (dict(summary(False, reason="off", hint=f"Run: {custom}"), details="junk"), ""),
            (dict(summary(False, reason="off", hint=f"Run: {custom}"), details=None), ""),
        ]
        for status, expected in cases:
            with self.subTest(hint=status["hint"], details=status["details"]):
                self.assertEqual(vm_status_text(status)[2], expected)

    def test_vm_mode_titles(self):
        self.assertEqual(VM_MODE_TITLES, {"auto": "Disposable VM when available", "always": "Disposable VM only",
                                          "never": "This machine (no disposable VM)"})
        self.assertEqual(tuple(VM_MODE_TITLES), VM_MODES)
        self.assertEqual(VM_MODES, ("auto", "always", "never"))

    # Regression: str() of the KeyError raised by get_provider() is the repr() of its message, which used to put
    # the reason in double quotes ('hyperv cannot be used: "unknown VM provider ...".').
    def test_real_unknown_provider_summary_has_no_stray_quotes(self):
        cfg = S.config()
        cfg.set("vm.provider", "hyperv")
        with no_subprocess():  # an unknown provider never reaches Windows Sandbox
            status = core_vm.availability_summary(cfg)
        self.assertEqual(vm_status_text(status)[0], f"hyperv cannot be used: {UNKNOWN_PROVIDER_REASON}.")


# ============================================================================= main window options
class OptionsPanelVmTests(unittest.TestCase):
    """'Run samples in' combo and the host label of the main window's options panel."""

    def setUp(self):
        S.reset_config()
        self.cfg = S.config()

    def tearDown(self):
        S.reset_config()

    def make(self, cfg=None, *, dynamic=True, environment=PHYSICAL, status=None):
        panel = OptionsPanel(cfg or self.cfg)
        self.addCleanup(self._dispose, panel)
        panel.dynamic_check.setChecked(dynamic)
        if environment is not None:
            panel.set_environment(environment)
        if status is not None:
            panel.set_vm_status(status)
        return panel

    @staticmethod
    def _dispose(panel):
        panel.deleteLater()
        S.process(10)

    def select(self, panel, mode):
        index = panel.vm_combo.findData(mode)
        self.assertGreaterEqual(index, 0, mode)
        panel.vm_combo.setCurrentIndex(index)

    def assert_host(self, panel, text, role):
        self.assertEqual(panel.host_label.text(), text)
        self.assertEqual(panel.host_label.objectName(), role)

    # ------------------------------------------------------------ combo
    def test_run_samples_in_combo(self):
        panel = self.make(dynamic=False)
        combo = panel.vm_combo
        self.assertEqual([(combo.itemText(i), combo.itemData(i)) for i in range(combo.count())],
                         [("Disposable VM when available", "auto"), ("Disposable VM only (Windows Sandbox)", "always"),
                          ("This machine", "never")])
        for i in range(combo.count()):
            tip = combo.itemData(i, Qt.ItemDataRole.ToolTipRole)
            self.assertTrue(tip.endswith(f"[vm.mode: {combo.itemData(i)}]"), tip)
        self.assertEqual(panel.vm_mode(), "auto")  # bundled default
        self.assertFalse(combo.isEnabled())  # the temp config has analysis.dynamic: false
        self.assertFalse(panel.dynamic_box.isEnabled())
        panel.dynamic_check.setChecked(True)
        self.assertTrue(combo.isEnabled())
        self.assertTrue(panel.dynamic_box.isEnabled())

    # ------------------------------------------------------------ host label: physical host
    def test_environment_not_detected_yet(self):
        panel = self.make(environment=None, status=AVAILABLE)
        self.assert_host(panel, f"Detecting the analysis environment{ELLIPSIS}", "mutedLabel")

    def test_checking_until_the_status_arrives(self):
        panel = self.make()
        self.assert_host(panel, PANEL_CHECKING, "mutedLabel")
        self.assertFalse(panel.uses_vm())
        self.select(panel, "always")
        self.assert_host(panel, PANEL_CHECKING, "mutedLabel")

    def test_available_sandbox_is_used(self):
        panel = self.make(status=AVAILABLE)
        self.assert_host(panel, PANEL_AVAILABLE, "mutedLabel")
        self.assertTrue(panel.uses_vm())
        options = panel.build_options()
        self.assertTrue(options.dynamic)
        self.assertEqual(options.vm_mode, "auto")
        self.assertIs(options.allow_physical_host, False)
        self.select(panel, "always")
        self.assert_host(panel, PANEL_AVAILABLE, "mutedLabel")
        self.assertTrue(panel.uses_vm())
        self.assertEqual(panel.build_options().vm_mode, "always")

    def test_networking_on_is_a_warning_only_with_dynamic_analysis(self):
        panel = self.make(status=summary(True, networking=True))
        self.assert_host(panel, PANEL_AVAILABLE_NET, "warningLabel")
        panel.dynamic_check.setChecked(False)
        self.assert_host(panel, PANEL_AVAILABLE_NET, "mutedLabel")
        self.assertEqual(panel.build_options().vm_mode, "")

    def test_always_without_sandbox_skips_dynamic_analysis(self):
        panel = self.make(status=NOT_ENABLED)
        self.select(panel, "always")
        self.assert_host(panel, f"Windows Sandbox cannot be used: {NOT_ENABLED_REASON}. Dynamic analysis will be "
                                f"skipped.\n{ENABLE_HINT}", "warningLabel")
        self.assertFalse(panel.uses_vm())
        self.assertEqual(panel.build_options().vm_mode, "always")
        panel.dynamic_check.setChecked(False)
        self.assertEqual(panel.host_label.objectName(), "mutedLabel")

    def test_auto_without_sandbox_explains_and_falls_back_to_the_physical_host_warning(self):
        panel = self.make(status=NOT_ENABLED)
        self.assert_host(panel, f"Windows Sandbox is not available: {NOT_ENABLED_REASON}.\n{ENABLE_HINT}\n"
                                f"{PHYSICAL_TEXT}", "warningLabel")
        self.assertFalse(panel.uses_vm())
        panel.dynamic_check.setChecked(False)
        self.assertEqual(panel.host_label.objectName(), "mutedLabel")

    def test_auto_without_sandbox_and_without_hint(self):
        panel = self.make(status=NO_SANDBOX_EDITION)
        self.assert_host(panel, f"Windows Sandbox is not available: {EDITION_REASON}.\n{PHYSICAL_TEXT}",
                         "warningLabel")

    def test_allow_physical_host_is_an_error(self):
        self.cfg.set("dynamic.allow_physical_host", True)
        panel = self.make(status=NOT_ENABLED)
        self.assert_host(panel, f"Windows Sandbox is not available: {NOT_ENABLED_REASON}.\n{ENABLE_HINT}\n"
                                f"{ALLOW_PHYSICAL_TEXT}", "errorLabel")
        self.assertIs(panel.build_options().allow_physical_host, False)  # never pre-approved by the panel
        panel.set_vm_status(AVAILABLE)  # the disposable VM wins when it can be used
        self.assert_host(panel, PANEL_AVAILABLE, "mutedLabel")
        self.select(panel, "never")
        self.assert_host(panel, ALLOW_PHYSICAL_TEXT, "errorLabel")

    def test_never_on_a_physical_host(self):
        panel = self.make(status=AVAILABLE)
        self.select(panel, "never")
        self.assert_host(panel, PHYSICAL_TEXT, "warningLabel")
        self.assertFalse(panel.uses_vm())
        self.assertEqual(panel.vm_mode(), "never")
        self.assertEqual(panel.build_options().vm_mode, "never")

    # ------------------------------------------------------------ host label: inside a VM
    def test_inside_a_vm(self):
        panel = self.make(environment=LAB_VM, status=AVAILABLE)
        self.assert_host(panel, "Virtual machine detected (VMware).", "mutedLabel")
        self.assertFalse(panel.uses_vm())  # auto inside a VM: run directly
        self.select(panel, "never")
        self.assert_host(panel, "Virtual machine detected (VMware).", "mutedLabel")
        self.assertFalse(panel.uses_vm())
        self.select(panel, "always")
        self.assert_host(panel, PANEL_AVAILABLE, "mutedLabel")
        self.assertTrue(panel.uses_vm())
        panel.set_vm_status(NOT_ENABLED)
        self.assert_host(panel, f"Windows Sandbox cannot be used: {NOT_ENABLED_REASON}. Dynamic analysis will be "
                                f"skipped.\n{ENABLE_HINT}", "warningLabel")

    def test_inside_a_vm_of_unknown_type(self):
        panel = self.make(environment=EnvironmentInfo(hostname="VM", is_vm=True, vm_type=""))
        self.assert_host(panel, "Virtual machine detected (unknown).", "mutedLabel")

    # ------------------------------------------------------------ options / config
    def test_build_options_has_no_vm_mode_without_dynamic_analysis(self):
        panel = self.make(dynamic=False, status=AVAILABLE)
        for mode in VM_MODES:
            with self.subTest(mode=mode):
                self.select(panel, mode)
                options = panel.build_options()
                self.assertFalse(options.dynamic)
                self.assertEqual(options.vm_mode, "")
                self.assertEqual(panel.vm_mode(), mode)

    def test_vm_mode_values_from_the_config(self):
        cases = [("always", "always"), ("never", "never"), ("auto", "auto"), ("off", "never"), ("ON", "always"),
                 (" Required ", "always"), ("disabled", "never"), ("yes", "always"), (True, "always"),
                 ("bogus", "auto"), (None, "auto"), ("", "auto")]
        for value, expected in cases:
            with self.subTest(value=value):
                cfg = S.config()
                cfg.set("vm.mode", value)
                self.assertEqual(self.make(cfg).vm_mode(), expected)

    def test_vm_mode_spellings_in_config_yaml(self):
        for text, expected in (("always", "always"), ("never", "never"), ("auto", "auto"), ("on", "always"),
                               ("yes", "always"), ("'off'", "never"), ('"no"', "never")):
            with self.subTest(yaml=text):
                write_vm_yaml(text)
                self.assertEqual(self.make(Config()).vm_mode(), expected)

    # Regression: an unquoted `vm:\n  mode: off` (or `no` / `false`) in config.yaml is the YAML boolean False,
    # which normalise_mode() used to turn into "" -> "auto" instead of "never".
    def test_vm_mode_off_in_config_yaml_selects_this_machine(self):
        for text in ("off", "no", "false", "Off", "NO"):
            with self.subTest(yaml=text):
                write_vm_yaml(text)
                cfg = Config()
                self.assertIs(cfg.get("vm.mode"), False)  # what YAML 1.1 makes of it
                self.assertEqual(core_vm.normalise_mode(cfg.get("vm.mode")), "never")
                panel = self.make(cfg)
                self.assertEqual(panel.vm_mode(), "never")
                self.assertEqual(panel.vm_combo.currentData(), "never")
                self.assertFalse(panel.uses_vm())

    def test_apply_config_changes_reloads_only_a_changed_vm_mode(self):
        panel = self.make(status=AVAILABLE)
        self.select(panel, "never")  # per-run choice
        self.cfg.set("vm.mode", "always")
        panel.apply_config_changes(["dynamic.timeout"])
        self.assertEqual(panel.vm_mode(), "never")
        self.assert_host(panel, PHYSICAL_TEXT, "warningLabel")
        panel.apply_config_changes(["vm.mode"])
        self.assertEqual(panel.vm_mode(), "always")
        self.assert_host(panel, PANEL_AVAILABLE, "mutedLabel")

    def test_set_vm_status_keeps_a_copy_and_ignores_junk(self):
        status = summary(True)
        panel = self.make(status=status)
        status["available"] = False  # the caller's dict changes later
        self.assertTrue(panel.uses_vm())
        self.assertIs(panel.vm_status["available"], True)
        for junk in ("available", ["available"], 1, None):
            with self.subTest(junk=junk):
                panel.set_vm_status(AVAILABLE)
                panel.set_vm_status(junk)
                self.assertIsNone(panel.vm_status)
                self.assert_host(panel, PANEL_CHECKING, "mutedLabel")
                self.assertFalse(panel.uses_vm())

    def test_provider_title_and_reason_come_from_the_status(self):
        panel = self.make(status=summary(False, title="Hyper-V VM", provider="hyperv", reason="no hypervisor."))
        self.assert_host(panel, f"Hyper-V VM is not available: no hypervisor.\n{PHYSICAL_TEXT}", "warningLabel")
        self.select(panel, "always")
        self.assert_host(panel, "Hyper-V VM cannot be used: no hypervisor. Dynamic analysis will be skipped.",
                         "warningLabel")
        panel.set_vm_status(summary(True, title="Hyper-V VM", provider="hyperv"))
        self.assert_host(panel, "Samples run in a disposable Hyper-V VM (no network access) that is discarded "
                                "afterwards - nothing is executed on this computer.", "mutedLabel")
        panel.set_vm_status({"available": False})  # minimal dict: defaults for title and reason
        self.assert_host(panel, "Windows Sandbox cannot be used: not available. Dynamic analysis will be skipped.",
                         "warningLabel")


# ============================================================================= worker
class WorkerVmNoteTests(unittest.TestCase):
    """Why the VM was not used - from the pipeline's vm_decision to the physical-host question."""

    def decision(self, reason=NOT_ENABLED_REASON + ".", hint=ENABLE_HINT):
        return VMDecision(False, "auto", WindowsSandboxProvider(S.config()), reason=reason, hint=hint)

    @staticmethod
    def ctx(decision, name="invoice.exe"):
        return SimpleNamespace(sample=SimpleNamespace(name=name), shared={"vm_decision": decision})

    def make_thread(self):
        thread = PipelineThread(S.config(), paths=[])  # never started
        self.addCleanup(thread.deleteLater)
        thread.pipeline = SimpleNamespace(environment=PHYSICAL)
        guard = threading.Timer(5.0, thread.cancel_token.cancel)  # a missing answer must not hang the test
        guard.daemon = True
        guard.start()
        self.addCleanup(guard.cancel)
        return thread

    def test_note_names_the_provider_the_reason_and_the_hint(self):
        self.assertEqual(_vm_note(self.ctx(self.decision())),
                         f"A disposable Windows Sandbox could not be used: {NOT_ENABLED_REASON}.\n{ENABLE_HINT}")

    def test_note_without_hint_is_one_line(self):
        self.assertEqual(_vm_note(self.ctx(self.decision(reason=RESTART_REASON, hint=""))),
                         f"A disposable Windows Sandbox could not be used: {RESTART_REASON}.")

    def test_no_note_when_not_applicable(self):
        provider = WindowsSandboxProvider(S.config())
        cases = {
            "no shared dict": SimpleNamespace(sample=SimpleNamespace(name="x.exe")),
            "no decision": SimpleNamespace(shared={}),
            "decision None": self.ctx(None),
            "vm.mode never": self.ctx(VMDecision(False, "never", reason="disposable VM disabled (vm.mode = never)")),
            "inside a VM": self.ctx(VMDecision(False, "auto", reason="ADAPT already runs inside a virtual machine")),
            "empty reason": self.ctx(VMDecision(False, "auto", provider, reason="", hint=ENABLE_HINT)),
        }
        for name, ctx in cases.items():
            with self.subTest(case=name):
                self.assertEqual(_vm_note(ctx), "")

    def test_unknown_provider_decision_gives_no_note(self):
        cfg = S.config()
        cfg.set("vm.provider", "hyperv")
        with no_subprocess():  # an unknown provider never reaches Windows Sandbox
            decision = core_vm.decide(cfg, SimpleNamespace(vm_mode="auto"), PHYSICAL)
        self.assertFalse(decision.use)
        self.assertIsNone(decision.provider)
        self.assertIn("unknown VM provider 'hyperv'", decision.reason)
        self.assertTrue(decision.hint.startswith("Set vm.provider to one of: "), decision.hint)
        self.assertIn("windows_sandbox", decision.hint)
        # Surprising but current behaviour: provider is None, so the physical-host question does not say that
        # vm.provider is invalid (the reason and hint above are only logged / stored in the report).
        self.assertEqual(_vm_note(self.ctx(decision)), "")

    def test_confirm_request_keeps_the_note(self):
        request = ConfirmRequest("invoice.exe", PHYSICAL, "the note")
        self.assertEqual((request.sample_name, request.vm_note), ("invoice.exe", "the note"))
        self.assertIs(request.environment, PHYSICAL)
        self.assertFalse(request.answered)
        self.assertIsNone(request.answer)
        self.assertEqual(ConfirmRequest("x.exe", None, None).vm_note, "")
        self.assertEqual(ConfirmRequest("x.exe").vm_note, "")
        request.set_answer("maybe")  # unknown answers become the safe one
        self.assertTrue(request.answered)
        self.assertEqual(request.answer, ANSWER_SKIP)
        request.set_answer(ANSWER_EXECUTE)  # only the first answer counts
        self.assertEqual(request.answer, ANSWER_SKIP)
        self.assertEqual(request.wait(), ANSWER_SKIP)

    def test_confirm_sends_the_vm_note_and_asks_once_per_batch(self):
        thread = self.make_thread()
        requests: list = []

        def handler(request):
            requests.append(request)
            request.set_answer(ANSWER_SKIP)

        thread.confirm_requested.connect(handler)
        thread.confirm_handler_connected = True
        ctx = self.ctx(self.decision())
        with self.assertLogs("adapt.gui.worker", level="WARNING") as logs:
            self.assertFalse(thread._confirm(ctx))
        self.assertTrue(any("not confirmed" in line for line in logs.output), logs.output)
        self.assertEqual(len(requests), 1)
        request = requests[0]
        self.assertEqual(request.sample_name, "invoice.exe")
        self.assertIs(request.environment, PHYSICAL)
        self.assertEqual(request.vm_note, _vm_note(ctx))
        self.assertTrue(request.vm_note.startswith("A disposable Windows Sandbox could not be used: "))
        self.assertIsNone(thread.pending_confirm)
        self.assertFalse(thread._confirm(self.ctx(self.decision(), name="second.exe")))  # cached answer
        self.assertEqual(len(requests), 1)
        self.assertEqual(thread.confirm_calls, 2)

    def test_confirm_returns_true_when_the_user_executes(self):
        thread = self.make_thread()
        thread.confirm_requested.connect(lambda request: request.set_answer(ANSWER_EXECUTE))
        thread.confirm_handler_connected = True
        with self.assertLogs("adapt.gui.worker", level="WARNING") as logs:
            self.assertTrue(thread._confirm(self.ctx(self.decision())))
        self.assertTrue(any("PHYSICAL host confirmed" in line for line in logs.output), logs.output)
        self.assertTrue(thread._confirm(self.ctx(self.decision())))
        self.assertFalse(thread.cancel_token.cancelled)

    def test_confirm_without_a_handler_skips_without_asking(self):
        thread = self.make_thread()
        requests: list = []
        thread.confirm_requested.connect(requests.append)
        self.assertFalse(thread._confirm(self.ctx(self.decision())))
        self.assertEqual(requests, [])
        self.assertEqual(thread.confirm_calls, 1)


# ============================================================================= physical-host dialog
class PhysicalHostDialogVmTests(unittest.TestCase):
    NOTE = f"A disposable Windows Sandbox could not be used: {NOT_ENABLED_REASON}.\n{ENABLE_HINT}"

    def make(self, **kwargs):
        dlg = PhysicalHostDialog("invoice.exe", PHYSICAL, None, **kwargs)
        self.addCleanup(self._dispose, dlg)
        return dlg

    @staticmethod
    def _dispose(dlg):
        dlg.deleteLater()
        S.process(10)

    def test_note_is_shown_as_plain_warning_text(self):
        dlg = self.make(vm_note=self.NOTE)
        self.assertIsNotNone(dlg.vm_label)
        self.assertTrue(dlg.isAncestorOf(dlg.vm_label))
        self.assertEqual(dlg.vm_label.text(), self.NOTE)
        self.assertEqual(dlg.vm_label.objectName(), "warningLabel")
        self.assertEqual(dlg.vm_label.textFormat(), Qt.TextFormat.PlainText)
        self.assertEqual(dlg.answer, ANSWER_SKIP)
        self.assertTrue(dlg.skip_button.isDefault())
        self.assertFalse(dlg.execute_button.isEnabled())
        dlg.ack_check.setChecked(True)
        self.assertTrue(dlg.execute_button.isEnabled())
        dlg.reject()  # Escape / close keeps the safe answer
        self.assertEqual(dlg.answer, ANSWER_SKIP)

    def test_execute_needs_the_acknowledgement(self):
        dlg = self.make(vm_note=self.NOTE)
        dlg._execute()  # defensive path: not acknowledged -> nothing happens
        self.assertEqual(dlg.answer, ANSWER_SKIP)
        dlg.ack_check.setChecked(True)
        dlg.execute_button.click()
        self.assertEqual(dlg.answer, ANSWER_EXECUTE)

    def test_markup_in_the_note_stays_literal(self):
        note = "A disposable <b>Windows Sandbox</b> could not be used: <img src=x onerror=alert(1)> & more."
        dlg = self.make(vm_note=note)
        self.assertEqual(dlg.vm_label.text(), note)
        self.assertEqual(dlg.vm_label.textFormat(), Qt.TextFormat.PlainText)

    def test_no_note_no_label(self):
        self.assertIsNone(self.make().vm_label)
        self.assertIsNone(self.make(vm_note="").vm_label)

    def test_ask_physical_host_offscreen_answers_skip_without_a_dialog(self):
        self.assertTrue(widgets.is_offscreen())
        with mock.patch("adapt.gui.dialogs.PhysicalHostDialog") as dialog_cls, \
                self.assertLogs("adapt.gui.dialogs", level="WARNING"):
            self.assertEqual(ask_physical_host(None, "invoice.exe", PHYSICAL, vm_note=self.NOTE), ANSWER_SKIP)
            self.assertEqual(ask_physical_host(None, "invoice.exe"), ANSWER_SKIP)
        dialog_cls.assert_not_called()


# ============================================================================= report view
def vm_report(vm=VM_DONE, *, host=SANDBOX_HOST, analysis_host=PHYSICAL) -> dict:
    """Synthetic report dict with ``dynamic.vm`` / ``meta.host`` / ``meta.analysis_host`` (None: left out)."""
    data = S.synthetic_report()
    if host is not None:
        data["meta"]["host"] = host.to_dict()
    if analysis_host is not None:
        data["meta"]["analysis_host"] = analysis_host.to_dict()
    if vm is not None:
        data["dynamic"]["vm"] = copy.deepcopy(vm)
    return data


class ReportViewVmTests(unittest.TestCase):
    """Overview tab of the report viewer for reports of a disposable-VM run."""

    def setUp(self):
        self.view = ReportView()

    def tearDown(self):
        self.view.deleteLater()
        S.process(10)

    def load(self, data):
        with self.assertNoLogs("adapt.gui.report", level="ERROR"):
            self.view.load_dict(data)

    def titles(self):
        return [title for title, _rows in self.view.overview._sections]

    def rows(self, title):
        matches = [rows for t, rows in self.view.overview._sections if t == title]
        self.assertEqual(len(matches), 1, f"section {title!r}: {self.titles()}")
        return list(matches[0])

    def item(self, section, field):
        tree = self.view.overview
        for i in range(tree.topLevelItemCount()):
            top = tree.topLevelItem(i)
            if top.text(0) == section:
                for j in range(top.childCount()):
                    if top.child(j).text(0) == field:
                        return top.child(j)
        self.fail(f"no row {section} / {field}")

    def assert_warning_colour(self, section, field):
        self.assertEqual(self.item(section, field).foreground(1).color(), theme.color("warning"), field)

    def assert_no_colour(self, section, field):
        self.assertEqual(self.item(section, field).foreground(1).style(), Qt.BrushStyle.NoBrush, field)

    def test_completed_run_rows(self):
        self.load(vm_report())
        self.assertEqual(self.rows("Disposable VM"), VM_DONE_ROWS)
        titles = self.titles()
        self.assertLess(titles.index("Host"), titles.index("Disposable VM"))
        for field, value, _colour in VM_DONE_ROWS:
            self.assertEqual(self.item("Disposable VM", field).text(1), value)
            self.assert_no_colour("Disposable VM", field)

    def test_host_section_marks_the_sandbox_and_names_the_analysis_computer(self):
        self.load(vm_report())
        host = self.rows("Host")
        self.assertIn(("Host name", "8F3C2A1B-SANDBOX"), host)
        self.assertIn(("OS", "Windows 10.0.22631"), host)
        self.assertIn(("Isolation", "Windows Sandbox (disposable VM)", None), host)
        self.assertEqual(host[-1], ("Analysis computer",
                                    "ANALYST-WS01 (physical host) - static analysis, rules and reports"))
        self.assert_no_colour("Host", "Isolation")

    def test_analysis_computer_that_is_itself_a_vm(self):
        self.load(vm_report(analysis_host=LAB_VM))
        self.assertIn(("Analysis computer", "LAB-VM (virtual machine (VMware)) - static analysis, rules and reports"),
                      self.rows("Host"))

    def test_failed_run_highlights_result_networking_and_vm_not_discarded(self):
        self.load(vm_report(VM_BOOT_TIMEOUT))
        rows = self.rows("Disposable VM")
        self.assertEqual(rows, [
            ("Provider", "Windows Sandbox", None),
            ("Mode", "always (disposable VM only)", None),
            ("Result", "failed (boot_timeout): the ADAPT agent in the VM did not report within 240 s", "warning"),
            ("Networking", "ON - the sample had internet access", "warning"),
            ("Memory", "8192 MB", None),
            ("Start-up time", "4 min 0 s", None),
            ("Results imported", "none", None),
            ("VM discarded", "NO - make sure the Windows Sandbox window was closed", "warning"),
            ("How to fix", "Increase vm.boot_timeout (Settings > Virtual machine) or close other programs.", None),
        ])
        for field in ("Result", "Networking", "VM discarded"):
            self.assert_warning_colour("Disposable VM", field)
        for field in ("Provider", "Results imported", "How to fix"):
            self.assert_no_colour("Disposable VM", field)

    def test_unavailable_vm_with_physical_host(self):
        self.load(vm_report(VM_UNAVAILABLE, host=PHYSICAL, analysis_host=None))
        self.assertEqual(self.rows("Disposable VM"), [
            ("Provider", "Windows Sandbox", None),
            ("Mode", "always (disposable VM only)", None),
            ("Result", f"not used: {NOT_ENABLED_REASON}", "warning"),
            ("How to fix", ENABLE_HINT, None),
        ])
        self.assert_warning_colour("Disposable VM", "Result")
        host = self.rows("Host")
        self.assertIn(("Isolation", "PHYSICAL HOST", "warning"), host)
        self.assertNotIn("Analysis computer", [row[0] for row in host])
        self.assert_warning_colour("Host", "Isolation")

    def test_report_without_vm_has_no_disposable_vm_section(self):
        self.load(S.synthetic_report())
        titles = self.titles()
        self.assertNotIn("Disposable VM", titles)
        self.assertNotIn("Host", titles)  # no meta.host in a normal report
        self.assertIn("Sample", titles)
        self.assertIn("Analysis", titles)

    def test_malformed_vm_data_is_ignored(self):
        for value in ("junk", [], {}, None, 42, ["Provider", "x"]):
            with self.subTest(vm=value):
                data = vm_report(None)
                data["dynamic"]["vm"] = value
                self.load(data)
                self.assertNotIn("Disposable VM", self.titles())
                self.assertIn("Host", self.titles())

    def test_long_multi_line_guest_message_is_collapsed_and_truncated(self):
        message = "line one\n\n   line two\t" + "x" * 600
        self.load(vm_report(dict(VM_BOOT_TIMEOUT, state="", message=message)))
        collapsed = " ".join(message.split())
        result = dict((k, v) for k, v, _c in self.rows("Disposable VM"))["Result"]
        self.assertEqual(result, f"failed (error): {collapsed[:497]}...")
        self.assertNotIn("\n", result)

    def test_switching_back_to_a_normal_report_removes_the_section(self):
        self.load(vm_report())
        self.assertIn("Disposable VM", self.titles())
        self.load(S.synthetic_report())
        self.assertNotIn("Disposable VM", self.titles())


if __name__ == "__main__":
    unittest.main()
