"""Offscreen tests of the ADAPT GUI building blocks (no analysis is run here).

Theme, tables, log view, ReportView (empty / partial / synthetic reports), the dialogs
(physical-host confirmation, tools incl. invalid settings, plugins, re-process) and the
settings dialog (saving into a temp config). Screenshots go to %TEMP%\\adapt_gui_shots.

Run: .venv\\Scripts\\python.exe tests\\gui\\test_gui_widgets.py -v
"""

from __future__ import annotations

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _gui_support as S  # noqa: E402  - must be imported before anything from adapt

from PySide6.QtCore import QMimeData, QPointF, Qt, QUrl  # noqa: E402
from PySide6.QtGui import QColor, QDropEvent  # noqa: E402
from PySide6.QtWidgets import QCheckBox, QComboBox, QDoubleSpinBox, QLineEdit, QPlainTextEdit, QSpinBox  # noqa: E402

APP = S.app()

from adapt.core.config import Config  # noqa: E402
from adapt.gui import app as gui_app  # noqa: E402
from adapt.gui import dialogs, theme  # noqa: E402
from adapt.gui.main_window import QueueWidget  # noqa: E402
from adapt.gui.report_view import TAB_NAMES, ReportView, build_timeline, defang_ioc  # noqa: E402
from adapt.gui.settings_dialog import SettingsDialog, editor_from_plugin_option  # noqa: E402
from adapt.gui.toolscan import ToolResults  # noqa: E402
from adapt.gui.widgets import Column, DataTable, LogView, PathEdit  # noqa: E402
from adapt.gui.worker import ANSWER_SKIP  # noqa: E402

INVALID_TOOLS = ToolResults({"ghidra": None, "sysmon": r"C:\Windows\Sysmon64.exe"}, {"ghidra": r"C:\nope\ghidra"})


def tearDownModule():  # noqa: N802
    theme.apply_theme(APP, "dark")
    S.cleanup()


class ThemeTests(unittest.TestCase):
    def tearDown(self):
        theme.apply_theme(APP, "dark")

    def test_apply_both_themes(self):
        for name in ("light", "dark"):
            self.assertEqual(theme.apply_theme(APP, name), name)
            self.assertEqual(theme.current_theme(), name)
            self.assertTrue(APP.styleSheet())
        self.assertEqual(theme.apply_theme(APP, "no-such-theme"), theme.DEFAULT_THEME)
        self.assertEqual(theme.normalize("LIGHT"), "light")

    def test_colors(self):
        self.assertEqual(theme.status_key("skipped"), "muted")
        for status in ("ok", "skipped", "error", "unavailable", "cancelled", "running", "pending", "weird"):
            value = theme.status_color(status)
            self.assertTrue(value is None or isinstance(value, QColor), status)
        for verdict in ("malicious", "suspicious", "clean", "unknown", None, "x"):
            self.assertIsInstance(theme.verdict_color(verdict), QColor)
        for severity in (1, 5, 10, "high", None):
            self.assertIsInstance(theme.severity_color(severity), QColor)
        self.assertFalse(theme.app_icon().isNull(), "adapt.ico/png must be bundled in adapt/resources/icons")


class DataTableTests(unittest.TestCase):
    def make(self):
        table = DataTable([Column("Name", "name"), Column("Size", "size", "size")],
                          hidden_predicate=lambda r: bool(r.get("noise")), key_func=lambda r: r["name"])
        table.set_records([{"name": "alpha", "size": 10}, {"name": "beta", "size": 2048},
                           {"name": "gamma", "size": 1, "noise": True}])
        return table

    def test_filter_and_hidden_rows(self):
        table = self.make()
        self.assertEqual(table.row_count(), 3)
        self.assertEqual(table.visible_count(), 2)
        self.assertEqual(table.hidden_count(), 1)
        table.hidden_check.setChecked(True)
        self.assertEqual(table.visible_count(), 3)
        table.set_filter_text("alp")
        self.assertEqual([r["name"] for r in table.visible_records()], ["alpha"])
        table.set_filter_text("")
        self.assertEqual(table.visible_count(), 3)

    def test_upsert_and_csv(self):
        table = self.make()
        table.upsert({"name": "alpha", "size": 11})
        table.upsert({"name": "delta", "size": 5})
        self.assertEqual(table.row_count(), 4)
        self.assertEqual(next(r for r in table.records() if r["name"] == "alpha")["size"], 11)
        path = os.path.join(S.WORK, "table.csv")
        self.assertGreaterEqual(table.export_csv(path), 3)
        with open(path, encoding="utf-8-sig") as fh:
            self.assertIn("alpha", fh.read())


class LogViewTests(unittest.TestCase):
    def test_line_cap_and_levels(self):
        view = LogView(max_lines=100)
        for i in range(250):
            view.append_message(f"message {i}", "ERROR" if i % 50 == 0 else "INFO")
        view.flush()
        lines = view.lines()
        self.assertLessEqual(len(lines), 100)
        self.assertIn("message 249", lines[-1])
        self.assertLessEqual(view.text.document().blockCount(), 100)
        view.set_min_level(40)
        view.flush()
        shown = [line for line in view.plain_text().splitlines() if line.strip()]
        self.assertTrue(shown and all("ERROR" in line for line in shown), shown[:5])
        view.append_payload({"level": "WARNING", "message": "payload line", "logger": "adapt.test"})
        view.set_min_level(10)
        view.flush()
        self.assertIn("payload line", view.plain_text())


class QueueDropTests(unittest.TestCase):
    def test_drop_is_copy_only(self):
        queue = QueueWidget()
        got = []
        queue.paths_dropped.connect(got.append)
        sample = S.benign_copy("drop")
        mime = QMimeData()
        mime.setUrls([QUrl.fromLocalFile(sample)])
        event = QDropEvent(QPointF(10, 10), Qt.DropAction.CopyAction | Qt.DropAction.MoveAction, mime,
                           Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier)
        queue.dropEvent(event)
        self.assertTrue(event.isAccepted())
        self.assertEqual(event.dropAction(), Qt.DropAction.CopyAction)
        self.assertEqual([os.path.normcase(p) for p in got[0]], [os.path.normcase(os.path.normpath(sample))])
        move_only = QDropEvent(QPointF(10, 10), Qt.DropAction.MoveAction, mime, Qt.MouseButton.LeftButton,
                               Qt.KeyboardModifier.NoModifier)
        queue.dropEvent(move_only)
        self.assertFalse(move_only.isAccepted())
        self.assertEqual(len(got), 1)
        self.assertTrue(os.path.isfile(sample), "dropped file must stay untouched")


class AppArgsTests(unittest.TestCase):
    def test_parse_args(self):
        cfg, theme_name, samples, ignored = gui_app.parse_args(
            ["-c", "my.yaml", "--theme", "light", "a.exe", "--weird", "--", "-b.exe"])
        self.assertEqual((cfg, theme_name), ("my.yaml", "light"))
        self.assertEqual(samples, ["a.exe", "-b.exe"])
        self.assertEqual(ignored, ["--weird"])
        self.assertEqual(gui_app.parse_args(["--config=x.yaml", "--theme=dark"])[:2], ("x.yaml", "dark"))
        self.assertEqual(gui_app.parse_args([]), (None, None, [], []))


class ReportViewTests(unittest.TestCase):
    def setUp(self):
        self.view = ReportView()
        self.view.resize(1280, 820)

    def tearDown(self):
        self.view.deleteLater()
        S.process(10)

    def load(self, data, **kwargs):
        with self.assertNoLogs("adapt.gui.report", level="ERROR"):
            self.view.load_dict(data, **kwargs)

    def test_empty_and_malformed_reports(self):
        weird = {"sample": None, "network": None, "iocs": "x", "rules": [None, 1, {"rule_type": "yara"}],
                 "plugin_status": [], "processes": [{"pid": None}, "junk"], "timeline": [{}, None],
                 "findings": [{"severity": "high"}, {"severity": None}], "static": [], "dynamic": None,
                 "score": "n/a", "verdict": None, "errors": ["plain string"], "warnings": [None, "w"],
                 "artifacts": [{"path": None}], "registry": [{}], "files": [{"action": "created"}]}
        for data in ({}, {"sample": {}}, {"report_version": "9.9"}, weird):
            self.load(data)
            for name in TAB_NAMES:
                self.assertTrue(self.view.select_tab(name), name)
                S.process(2)
        self.view.clear()
        self.assertFalse(self.view.has_report())
        self.assertFalse(self.view.load_file(os.path.join(S.WORK, "missing", "report.json")))
        broken = os.path.join(S.WORK, "broken.json")
        with open(broken, "w", encoding="utf-8") as fh:
            fh.write("[1, 2")
        self.assertFalse(self.view.load_file(broken))
        self.assertEqual(self.view.title_label.text(), "Cannot load report")

    def test_synthetic_report_all_tabs(self):
        data = S.synthetic_report()
        folder = os.path.join(S.WORK, "synthetic")
        os.makedirs(folder, exist_ok=True)
        path = os.path.join(folder, "report.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        loaded = []
        self.view.report_loaded.connect(loaded.append)
        with self.assertNoLogs("adapt.gui.report", level="ERROR"):
            self.assertTrue(self.view.load_file(folder))  # run folder -> report.json
        self.assertTrue(self.view.has_report())
        self.assertEqual(len(loaded), 1)
        self.assertEqual(os.path.normcase(self.view.output_dir), os.path.normcase(folder))
        self.assertIn("ADAPTTest_gui_synthetic.exe", self.view.title_label.text())
        self.assertEqual(self.view.badge.verdict, "suspicious")
        t = self.view.tables
        self.assertEqual(t["findings"].row_count(), 3)
        self.assertEqual(t["top_findings"].row_count(), 3)
        self.assertEqual((t["registry"].row_count(), t["registry"].visible_count()), (2, 1))
        t["registry"].hidden_check.setChecked(True)
        self.assertEqual(t["registry"].visible_count(), 2)
        self.assertEqual((t["files"].row_count(), t["files"].visible_count()), (3, 2))
        self.assertEqual((t["iocs"].row_count(), t["iocs"].visible_count()), (5, 4))
        self.assertEqual((t["dns"].row_count(), t["dns"].visible_count()), (2, 1))
        for name in ("http", "tls", "connections", "errors", "warnings", "artifacts"):
            self.assertEqual(t[name].row_count(), 1, name)
        self.assertEqual(t["commands"].row_count(), 2)
        self.assertEqual(t["timeline"].row_count(), 2)
        self.assertEqual(t["plugins"].row_count(), 4)
        self.assertGreaterEqual(self.view.process_tree.item_count(), 2)
        self.assertEqual({k: p.count() for k, p in self.view.rule_panels.items()},
                         {"YARA": 1, "Sigma": 1, "Snort": 1, "Other": 0})
        self.assertIn("rule ADAPT_synthetic", self.view.rule_panels["YARA"].all_text())
        rules_file = os.path.join(S.WORK, "rules.yar")
        self.view.rule_panels["YARA"].save_all(rules_file)
        with open(rules_file, encoding="utf-8") as fh:
            self.assertIn("ADAPT_synthetic", fh.read())
        self.assertEqual(self.view.json_static.top_level_count(), 2)
        self.assertEqual(self.view.json_dynamic.top_level_count(), 3)
        # IOCs: type filter, defang, copy
        combo = self.view.ioc_type_combo
        combo.setCurrentIndex(combo.findData("url"))
        self.assertEqual(t["iocs"].visible_count(), 1)
        self.view.ioc_defang_check.setChecked(True)
        values = self.view.ioc_values(t["iocs"].visible_records())
        self.assertEqual(values, ["hxxp://example[.]invalid/payload.bin"])
        self.view.copy_visible_iocs()
        self.assertIn("hxxp://example[.]invalid", APP.clipboard().text())
        combo.setCurrentIndex(0)
        self.view.ioc_defang_check.setChecked(False)
        self.assertEqual(t["iocs"].visible_count(), 4)
        # the Errors tab title shows the number of problems
        self.assertIn("Errors", self.view.tabs.tabText(self.view.tab_index("Errors")))
        for name in TAB_NAMES:
            self.assertTrue(self.view.select_tab(name))
            S.save_shot(self.view, f"report_synthetic_{name.lower()}")
        for i in range(self.view.network_tabs.count()):
            self.view.select_tab("Network")
            self.view.network_tabs.setCurrentIndex(i)
            S.save_shot(self.view, f"report_synthetic_network_{i}")

    def test_helpers(self):
        self.assertEqual(defang_ioc("url", "http://example.invalid/x"), "hxxp://example[.]invalid/x")
        self.assertEqual(defang_ioc("url", "https://a.b.invalid/p.php?q=1.2"), "hxxps://a[.]b[.]invalid/p.php?q=1.2")
        self.assertEqual(defang_ioc("domain", "evil.example.invalid"), "evil[.]example[.]invalid")
        self.assertEqual(defang_ioc("email", "x@evil.invalid"), "x[@]evil[.]invalid")
        self.assertEqual(defang_ioc("ip", "192.0.2.1"), "192[.]0[.]2[.]1")
        self.assertEqual(defang_ioc("sha256", "a.b"), "a.b")
        rows, synthetic = build_timeline({"processes": [{"pid": 1, "name": "x.exe", "start_time": "2026-01-01T00:00:00"}],
                                          "registry": [{"action": "value_set", "key": "HKCU\\X", "noise": True}]})
        self.assertTrue(synthetic)
        self.assertGreaterEqual(len(rows), 1)
        rows, synthetic = build_timeline(S.synthetic_report())
        self.assertFalse(synthetic)
        self.assertEqual(len(rows), 2)


class DialogTests(unittest.TestCase):
    def test_physical_host_dialog_is_safe_by_default(self):
        dlg = dialogs.PhysicalHostDialog("ADAPTTest_gui_sample.exe", None)
        self.assertEqual(dlg.answer, ANSWER_SKIP)
        self.assertTrue(dlg.skip_button.isDefault())
        self.assertFalse(dlg.execute_button.isEnabled())
        dlg.execute_button.click()  # disabled -> no effect
        self.assertEqual(dlg.answer, ANSWER_SKIP)
        dlg.ack_check.setChecked(True)
        self.assertTrue(dlg.execute_button.isEnabled())
        S.save_shot(dlg, "dialog_physical_host")
        dlg.reject()  # Escape / window close
        self.assertEqual(dlg.answer, ANSWER_SKIP)
        self.assertEqual(dialogs.ask_physical_host(None, "ADAPTTest_gui_sample.exe"), ANSWER_SKIP)

    def test_tools_dialog_shows_invalid_settings(self):
        dlg = dialogs.ToolsDialog(S.config(), ToolResults.of(INVALID_TOOLS))
        self.assertFalse(dlg.invalid_label.isHidden())
        self.assertIn("tools.ghidra", dlg.invalid_label.text())
        self.assertIn(r"C:\nope\ghidra", dlg.invalid_label.text())
        self.assertIn("invalid", dlg.summary.text())
        status = {r["name"]: r["status"] for r in dlg.table.records()}
        self.assertIn("setting ignored", status["ghidra"])
        self.assertTrue(status["sysmon"].startswith("found"))
        S.save_shot(dlg, "dialog_tools")
        msg = INVALID_TOOLS.invalid_message("ghidra", "Ghidra")
        self.assertIn("auto-detection found nothing", msg)
        self.assertEqual(INVALID_TOOLS.found_count(), 1)
        self.assertEqual(ToolResults.of(INVALID_TOOLS).invalid, INVALID_TOOLS.invalid)

    def test_tools_dialog_detects_in_background(self):
        dlg = dialogs.ToolsDialog(S.config())
        if not dlg.table.row_count():
            self.assertIsNotNone(S.wait_signal(dlg.detected, 120), "tool detection did not finish")
        self.assertGreater(dlg.table.row_count(), 0)

    def test_plugins_dialog(self):
        dlg = dialogs.PluginsDialog(S.config())
        if not dlg.plugin_table.row_count():
            self.assertIsNotNone(S.wait_signal(dlg.loaded, 60), "plugin discovery did not finish")
        self.assertGreater(dlg.plugin_table.row_count(), 10)
        dlg.resize(1000, 560)
        S.save_shot(dlg, "dialog_plugins")

    def test_reprocess_dialog_and_about(self):
        dlg = dialogs.ReprocessDialog(S.config(), initial_path=os.path.join(S.WORK, "x", "report.json"))
        values = dlg.values()
        self.assertTrue({"rule_types", "signatures", "rules", "reports", "output_dir"} <= set(values), values)
        S.save_shot(dlg, "dialog_reprocess")
        from adapt import __version__
        self.assertIn(__version__, dialogs.about_text(None, 3, 10))
        guide = dialogs.find_plugin_guide()
        self.assertTrue(guide is None or guide.is_file())


class SettingsDialogTests(unittest.TestCase):
    def setUp(self):
        S.reset_config()
        self.cfg = Config()

    def tearDown(self):
        S.reset_config()

    def make(self, **kwargs):
        dlg = SettingsDialog(self.cfg, tool_results=ToolResults.of(INVALID_TOOLS), **kwargs)
        if not dlg.plugins_ready:
            S.wait_signal(dlg.plugins_loaded, 60)
        self.assertTrue(dlg.plugins_ready, "plugins were not listed")
        self.saved = []
        dlg.saved.connect(self.saved.append)
        return dlg

    def test_tabs_screenshots_and_noop_save(self):
        dlg = self.make()
        self.assertEqual(dlg.tab_names(), list(SettingsDialog.TAB_NAMES))
        self.assertGreater(len(dlg.plugin_pages), 10)
        for name in SettingsDialog.TAB_NAMES:
            self.assertTrue(dlg.select_tab(name))
            S.save_shot(dlg, f"settings_{name.lower()}")
        self.assertTrue(dlg.save())
        self.assertEqual(self.saved, [[]])
        fresh = Config()
        self.assertFalse(fresh.get("analysis.dynamic"))
        self.assertFalse(fresh.get("general.open_report_when_done"))

    def test_change_persists_only_to_temp_config(self):
        dlg = self.make()
        old = int(self.cfg.get("dynamic.timeout"))
        dlg.editor("dynamic.timeout").set_value(old + 7)
        self.assertTrue(dlg.save())
        self.assertIn("dynamic.timeout", self.saved[0])
        self.assertEqual(os.path.normcase(str(self.cfg.user_file)), os.path.normcase(S.CONFIG_FILE))
        self.assertEqual(Config().get("dynamic.timeout"), old + 7)
        with open(S.CONFIG_FILE, encoding="utf-8") as fh:
            self.assertIn(str(old + 7), fh.read())

    def test_restore_defaults_removes_overrides(self):
        default = self.cfg.get_default("dynamic.timeout")
        self.cfg.set("dynamic.timeout", int(default) + 11)
        self.cfg.save()
        dlg = self.make()
        self.assertEqual(dlg.editor("dynamic.timeout").value(), int(default) + 11)
        dlg.restore_defaults()
        self.assertTrue(dlg.save())
        self.assertIn("dynamic.timeout", self.saved[0])
        self.assertEqual(Config().get("dynamic.timeout"), default)
        with open(S.CONFIG_FILE, encoding="utf-8") as fh:
            self.assertNotIn("timeout", fh.read())

    def test_plugin_toggle_and_option_forms(self):
        dlg = self.make(initial_tab="Plugins")
        name = "csv_iocs" if "csv_iocs" in dlg.plugin_pages else sorted(dlg.plugin_pages)[0]
        page = dlg.plugin_pages[name]
        self.assertTrue(dlg.select_plugin(name))
        S.save_shot(dlg, "settings_plugins_page")
        page.set_enabled(not page.enabled_default)
        item = dlg.plugin_item(name)
        self.assertEqual(item.checkState(0) == Qt.CheckState.Checked, page.is_enabled())
        self.assertTrue(dlg.save())
        self.assertIn(f"plugins.{name}", self.saved[0])
        self.assertEqual(Config().get(f"plugins.{name}.enabled"), not page.enabled_default)
        # every declared PluginOption got an editor of the right kind
        widget_types = {"bool": QCheckBox, "int": (QSpinBox, QLineEdit), "float": QDoubleSpinBox,
                        "str": QLineEdit, "choice": QComboBox, "path": PathEdit, "dir": PathEdit,
                        "list": QPlainTextEdit}
        seen = set()
        for page in dlg.plugin_pages.values():
            for key, editor in page.editors.items():
                expected = widget_types.get(editor.kind)
                if expected:
                    self.assertIsInstance(editor.widget, expected, f"{page.info.get('name')}.{key}")
                    seen.add(editor.kind)
        self.assertIn("bool", seen)

    def test_editor_from_plugin_option_kinds(self):
        cases = [({"key": "a", "type": "bool", "default": True}, QCheckBox, True),
                 ({"key": "b", "type": "int", "default": 5, "minimum": 1, "maximum": 9}, QSpinBox, 5),
                 ({"key": "c", "type": "float", "default": 0.5, "minimum": 0, "maximum": 1}, QDoubleSpinBox, 0.5),
                 ({"key": "d", "type": "str", "default": "x"}, QLineEdit, "x"),
                 ({"key": "e", "type": "choice", "default": "b", "choices": ["a", "b"]}, QComboBox, "b"),
                 ({"key": "f", "type": "path", "default": ""}, PathEdit, ""),
                 ({"key": "g", "type": "dir", "default": ""}, PathEdit, ""),
                 ({"key": "h", "type": "list", "default": ["x", "y"]}, QPlainTextEdit, ["x", "y"])]
        for option, widget_type, value in cases:
            editor = editor_from_plugin_option(option)
            self.assertIsInstance(editor.widget, widget_type, option)
            self.assertEqual(editor.value(), value, option)
        spin = editor_from_plugin_option(cases[1][0]).widget
        self.assertEqual((spin.minimum(), spin.maximum()), (1, 9))

    def test_invalid_tool_setting_shown(self):
        dlg = self.make(initial_tab="Tools")
        label = dlg._tool_status.get("ghidra")
        self.assertIsNotNone(label)
        self.assertIn("invalid", label.text().lower())
        self.assertIn(r"C:\nope\ghidra", label.toolTip())


if __name__ == "__main__":
    unittest.main()
