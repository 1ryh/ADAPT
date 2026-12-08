"""Report writers with text that cannot be encoded as UTF-8.

A lone UTF-16 surrogate (``"\\ud800"``) reaches a report through a file, registry or process name with an unpaired
surrogate, or through a ``\\ud800`` escape in a JSON input. Python cannot encode such a string as UTF-8, so a single
one stopped report.json / summary.json / report.html from being written, and ``uuid.uuid5`` raised on it while the
STIX bundle (iocs.stix.json) was built. The writers now keep their files valid (``\\udXXX`` escape) and the STIX ids
are computed from the surrogate-preserving encoding.

Run:  .\\.venv\\Scripts\\python.exe -m unittest tests.reports.test_unencodable_text -v
"""

from __future__ import annotations

import json
import re
import sys
import unittest
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _report_fixtures as fx  # noqa: E402

from adapt.core.models import (IOC, AnalysisReport, CommandEvent, FileEvent, ProcessInfo,  # noqa: E402
                               RegistryEvent, Sample)
from adapt.plugins.reports import _stix  # noqa: E402
from adapt.plugins.reports.csv_iocs import CsvIocs  # noqa: E402
from adapt.plugins.reports.html_report import HtmlReport  # noqa: E402
from adapt.plugins.reports.json_report import JsonReport  # noqa: E402

ODD = "name\ud800part"
#: how a lone surrogate looks in a written text file (backslashreplace)
ODD_WRITTEN = "name\\ud800part"
ID_RE = re.compile(r"^[a-z0-9-]+--[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


def odd_report() -> AnalysisReport:
    rep = AnalysisReport(sample=Sample(path="C:\\Samples\\" + ODD + ".exe", name=ODD + ".exe", size=10, md5=fx.MD5,
                                       sha1=fx.SHA1, sha256=fx.SHA256, category="pe_exe", extension=".exe"))
    rep.processes.append(ProcessInfo(pid=1234, ppid=1, name=ODD + ".exe", image="C:\\Temp\\" + ODD + ".exe",
                                     command_line="C:\\Temp\\" + ODD + ".exe --flag", is_root=True))
    rep.commands.append(CommandEvent(kind="process", command="cmd.exe /c echo " + ODD, interpreter="cmd.exe",
                                     pid=1234))
    rep.files.append(FileEvent(action="created", path="C:\\Users\\Public\\" + ODD + ".dat", size=4, pid=1234,
                               attributed=True))
    rep.registry.append(RegistryEvent(action="value_set", key="HKCU\\Software\\" + ODD, value_name="v" + ODD,
                                      data="d" + ODD, pid=1234, attributed=True))
    rep.iocs += [
        IOC(type="file_path", value="C:\\Users\\Public\\" + ODD + ".dat", sources=["dynamic:files"],
            confidence="high"),
        IOC(type="mutex", value="Mutex_" + ODD, sources=["dynamic:handles"], confidence="high"),
        IOC(type="registry_key", value="HKCU\\Software\\" + ODD, sources=["dynamic:registry"], confidence="medium"),
        IOC(type="domain", value="adapttest.invalid", sources=["dynamic:dns"], confidence="high"),
    ]
    rep.warnings.append("warning about " + ODD)
    rep.dynamic["zz_extra"] = {ODD: [ODD]}                     # in a key as well
    return rep


class _Case(unittest.TestCase):
    def setUp(self):
        self.tmp = fx.temp_dir("odd")
        self.addCleanup(fx.cleanup, self.tmp)
        self.cfg = fx.config()
        self.ctx = fx.make_ctx(odd_report(), self.tmp, self.cfg)

    def text(self, name: str, encoding: str = "utf-8") -> str:
        return (self.tmp / name).read_bytes().decode(encoding)     # strict: the file must be valid UTF-8


class JsonReportTests(_Case):
    def test_report_and_summary_are_valid_json(self):
        written = JsonReport(self.cfg).write(self.ctx)
        self.assertEqual(written, [str(self.tmp / "report.json"), str(self.tmp / "summary.json")])
        self.assertEqual(sorted(p.name for p in self.tmp.glob("*.tmp")), [])
        self.assertIn(ODD_WRITTEN, self.text("report.json"))
        data = json.loads(self.text("report.json"))
        self.assertEqual(data["sample"]["name"], ODD + ".exe")          # exact round trip
        self.assertEqual(data["processes"][0]["command_line"], "C:\\Temp\\" + ODD + ".exe --flag")
        self.assertEqual(data["files"][0]["path"], "C:\\Users\\Public\\" + ODD + ".dat")
        self.assertIn("warning about " + ODD, data["warnings"])
        self.assertEqual(data["dynamic"]["zz_extra"], {ODD: [ODD]})
        summary = json.loads(self.text("summary.json"))
        self.assertEqual(summary["sample"]["name"], ODD + ".exe")

    def test_report_json_loads_back_into_a_report(self):
        JsonReport(self.cfg).write(self.ctx)
        loaded = AnalysisReport.load(self.tmp / "report.json")
        self.assertEqual(loaded.sample.name, ODD + ".exe")
        self.assertEqual(loaded.registry[0].value_name, "v" + ODD)
        self.assertEqual([i.value for i in loaded.iocs if i.type == "mutex"], ["Mutex_" + ODD])


class HtmlReportTests(_Case):
    def test_html_report_is_written(self):
        written = HtmlReport(self.cfg).write(self.ctx)
        self.assertIn(str(self.tmp / "report.html"), written)
        text = self.text("report.html")
        self.assertIn(ODD_WRITTEN, text)
        self.assertNotIn("\ud800", text)


class CsvStixTests(_Case):
    def test_csv_and_stix_bundle_are_written(self):
        written = CsvIocs(self.cfg).write(self.ctx)
        self.assertEqual(written, [str(self.tmp / "iocs.csv"), str(self.tmp / "iocs.stix.json")])
        self.assertIn("Mutex_" + ODD_WRITTEN, self.text("iocs.csv", "utf-8-sig"))
        bundle = json.loads(self.text("iocs.stix.json"))
        patterns = [o.get("pattern", "") for o in bundle["objects"] if o["type"] == "indicator"]
        self.assertTrue(any("Mutex_" + ODD in p for p in patterns), patterns)
        self.assertTrue(any("adapttest.invalid" in p for p in patterns), patterns)   # the other IOCs are kept
        for obj in bundle["objects"]:
            self.assertRegex(obj["id"], ID_RE)

    def test_ids_of_valid_text_are_unchanged(self):
        # the ids are deterministic: regenerating a bundle must give the ids of earlier versions
        for name in ("indicator|domain|adapttest.invalid", "x", "", "gr\u00f6\u00dfe \u4f8b \U0001F600"):
            with self.subTest(name=name):
                self.assertEqual(_stix._uuid5(_stix.ADAPT_NAMESPACE, name), uuid.uuid5(_stix.ADAPT_NAMESPACE, name))
                self.assertEqual(_stix._uuid5(_stix.STIX_SCO_NAMESPACE, name),
                                 uuid.uuid5(_stix.STIX_SCO_NAMESPACE, name))
        self.assertEqual(_stix.sdo_id("indicator", "domain", "adapttest.invalid"),
                         f"indicator--{uuid.uuid5(_stix.ADAPT_NAMESPACE, 'indicator|domain|adapttest.invalid')}")
        canon = json.dumps({"value": "adapttest.invalid"}, sort_keys=True, separators=(",", ":"))
        self.assertEqual(_stix.sco_id("domain-name", {"value": "adapttest.invalid"}),
                         f"domain-name--{uuid.uuid5(_stix.STIX_SCO_NAMESPACE, canon)}")

    def test_ids_of_odd_text_are_stable_and_distinct(self):
        first = _stix.sdo_id("indicator", "mutex", "mutex_" + ODD)
        self.assertEqual(first, _stix.sdo_id("indicator", "mutex", "mutex_" + ODD))
        self.assertNotEqual(first, _stix.sdo_id("indicator", "mutex", "mutex_name\ufffdpart"))
        self.assertRegex(first, ID_RE)
        self.assertRegex(_stix.sco_id("mutex", {"name": "Mutex_" + ODD}), ID_RE)


if __name__ == "__main__":
    unittest.main()
