"""Tests for the ``csv_iocs`` reporter: iocs.csv and the STIX 2.1 bundle (iocs.stix.json)."""

from __future__ import annotations

import csv
import json
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _report_fixtures as fx  # noqa: E402

from adapt.core.models import IOC, AnalysisReport, Sample  # noqa: E402
from adapt.plugins.reports import _stix  # noqa: E402
from adapt.plugins.reports.csv_iocs import BATCH_EXTRA_COLUMNS, CSV_COLUMNS, CsvIocs, csv_text  # noqa: E402

BOM = b"\xef\xbb\xbf"
TS_RE = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$")
#: one comparison expression: [object-type:property.path = 'literal'] (literal: \\ and \' escapes only)
PATTERN_RE = re.compile(r"^\[(?P<obj>[a-z0-9-]+):(?P<path>[A-Za-z0-9_.'-]+) = '(?P<lit>(?:[^'\\]|\\['\\])*)'\]$")
#: deterministic ids: UUID version 5, RFC 4122 variant
ID_RE = re.compile(r"^[a-z0-9-]+--[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
SHA256_B = "d" * 63 + "4"


def unescape(literal: str) -> str:
    return re.sub(r"\\(['\\])", r"\1", literal)


def read_csv(path: Path) -> tuple[list[str], list[dict]]:
    with open(path, newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        rows = list(reader)
        return list(reader.fieldnames or []), rows


def by_type(bundle: dict, obj_type: str) -> list[dict]:
    return [o for o in bundle["objects"] if o["type"] == obj_type]


class CsvTests(unittest.TestCase):
    def setUp(self):
        self.tmp = fx.temp_dir("csv")
        self.rep = fx.xss_report(self.tmp)

    def tearDown(self):
        fx.cleanup(self.tmp)

    def _write(self, **options):
        cfg = fx.config()
        for key, value in options.items():
            cfg.set(f"plugins.csv_iocs.{key}", value)
        ctx = fx.make_ctx(self.rep, self.tmp, cfg)
        return CsvIocs(cfg).write(ctx)

    def test_csv_round_trip(self):
        written = self._write()
        path = self.tmp / "iocs.csv"
        self.assertEqual(written, [str(path), str(self.tmp / "iocs.stix.json")])
        raw = path.read_bytes()
        self.assertTrue(raw.startswith(BOM), "UTF-8 BOM expected (Excel)")
        self.assertIn(b"\r\n", raw)
        header, rows = read_csv(path)
        self.assertEqual(header, CSV_COLUMNS)
        expected = [i for i in self.rep.iocs if not i.whitelisted]
        self.assertEqual(len(rows), len(expected))
        values = {r["value"]: r for r in rows}
        # values containing quotes, commas, markup and backslashes survive the round trip unchanged
        for ioc in expected:
            if ioc.type == "command":
                continue  # formula escaped, see below
            self.assertIn(ioc.value, values, ioc.value)
            row = values[ioc.value]
            self.assertEqual(row["type"], ioc.type)
            self.assertEqual(row["sources"], "; ".join(ioc.sources))
            self.assertEqual(row["confidence"], ioc.confidence)
            self.assertEqual(row["whitelisted"], "false")
            self.assertEqual(row["context"], ioc.context)
        self.assertEqual(values["evil.example"]["defanged"], "evil[.]example")
        self.assertEqual(values["evil.example"]["sources"], "dynamic:dns; static:strings")
        url = next(r for r in rows if r["type"] == "url")
        self.assertTrue(url["defanged"].startswith("hxxp[://]evil[.]example/"), url["defanged"])
        self.assertEqual(values["bad@evil.example"]["defanged"], "bad[@]evil[.]example")
        self.assertEqual(values[r"HKCU\Software\ADAPTTest\it's"]["defanged"], r"HKCU\Software\ADAPTTest\it's")
        self.assertNotIn("microsoft.com", values, "whitelisted IOCs are excluded by default")
        # rows are sorted by type, value
        self.assertEqual([(r["type"], r["value"].lower()) for r in rows],
                         sorted((r["type"], r["value"].lower()) for r in rows))

    def test_formula_escaping(self):
        self._write()
        _, rows = read_csv(self.tmp / "iocs.csv")
        cmd = next(r for r in rows if r["type"] == "command")
        self.assertEqual(cmd["value"], "'=cmd|' /C calc'!A0")
        text = csv_text([{"type": "command", "value": v, "defanged": v, "sources": [], "context": "@x",
                          "confidence": "low", "whitelisted": False} for v in ("+1", "-2", "@SUM(1)", "\tx", "ok")])
        parsed = list(csv.DictReader(text.splitlines()))
        self.assertEqual([r["value"] for r in parsed], ["'+1", "'-2", "'@SUM(1)", "'\tx", "ok"])
        self.assertTrue(all(r["context"] == "'@x" for r in parsed))

    def test_formula_escaping_disabled(self):
        self._write(escape_formulas=False)
        _, rows = read_csv(self.tmp / "iocs.csv")
        self.assertEqual(next(r for r in rows if r["type"] == "command")["value"], "=cmd|' /C calc'!A0")

    def test_include_whitelisted(self):
        self._write(include_whitelisted=True)
        _, rows = read_csv(self.tmp / "iocs.csv")
        self.assertEqual(len(rows), len(self.rep.iocs))
        ms = next(r for r in rows if r["value"] == "microsoft.com")
        self.assertEqual(ms["whitelisted"], "true")
        bundle = json.loads((self.tmp / "iocs.stix.json").read_text(encoding="utf-8"))
        ind = [o for o in by_type(bundle, "indicator") if o["pattern"] == "[domain-name:value = 'microsoft.com']"]
        self.assertEqual(len(ind), 1)
        self.assertEqual(ind[0]["indicator_types"], ["benign"])

    def test_stix_disabled(self):
        written = self._write(stix=False)
        self.assertEqual(written, [str(self.tmp / "iocs.csv")])
        self.assertFalse((self.tmp / "iocs.stix.json").exists())

    def test_empty_report(self):
        cfg = fx.config()
        ctx = fx.make_ctx(fx.empty_report(), self.tmp, cfg)
        CsvIocs(cfg).write(ctx)
        header, rows = read_csv(self.tmp / "iocs.csv")
        self.assertEqual((header, rows), (CSV_COLUMNS, []))
        bundle = json.loads((self.tmp / "iocs.stix.json").read_text(encoding="utf-8"))
        self.assertEqual(sorted(o["type"] for o in bundle["objects"]), ["identity", "malware"])
        self.assertNotIn("sample_refs", by_type(bundle, "malware")[0])


class StixPatternTests(unittest.TestCase):
    CASES = [
        ("domain", "Evil.Example.", "[domain-name:value = 'evil.example']"),
        ("ip", "93.184.216.34", "[ipv4-addr:value = '93.184.216.34']"),
        ("ip", "93.184.216.34:443", "[ipv4-addr:value = '93.184.216.34']"),
        ("ip", "10.0.0.0/8", "[ipv4-addr:value = '10.0.0.0/8']"),
        ("ip", "2001:db8::1", "[ipv6-addr:value = '2001:db8::1']"),
        ("ip", "[2001:db8::1]:8443", "[ipv6-addr:value = '2001:db8::1']"),
        ("url", "http://evil.example/a'b\\c", "[url:value = 'http://evil.example/a\\'b\\\\c']"),
        ("sha256", fx.SHA256.upper(), f"[file:hashes.'SHA-256' = '{fx.SHA256}']"),
        ("sha1", fx.SHA1, f"[file:hashes.'SHA-1' = '{fx.SHA1}']"),
        ("md5", fx.MD5, f"[file:hashes.MD5 = '{fx.MD5}']"),
        ("email", "bad@evil.example", "[email-addr:value = 'bad@evil.example']"),
        ("registry_key", "HKCU\\Software\\ADAPTTest\\it's",
         "[windows-registry-key:key = 'HKEY_CURRENT_USER\\\\Software\\\\ADAPTTest\\\\it\\'s']"),
        ("registry_key", "HKLM\\SOFTWARE\\x", "[windows-registry-key:key = 'HKEY_LOCAL_MACHINE\\\\SOFTWARE\\\\x']"),
        ("mutex", "Global\\ADAPTTest_'m'", "[mutex:name = 'Global\\\\ADAPTTest_\\'m\\'']"),
        ("user_agent", "Mozilla/5.0 'x' \\",
         "[network-traffic:extensions.'http-request-ext'.request_header.'User-Agent' = 'Mozilla/5.0 \\'x\\' \\\\']"),
    ]

    def test_patterns(self):
        for ioc_type, value, expected in self.CASES:
            with self.subTest(ioc_type=ioc_type, value=value):
                built = _stix.pattern_for(ioc_type, value)
                self.assertIsNotNone(built)
                self.assertEqual(built[0], expected)
                self.assertRegex(built[0], PATTERN_RE)

    def test_file_path_uses_name_and_keeps_full_path(self):
        value = "C:\\Temp\\ADAPTTest's\\drop.exe"
        pattern, extra = _stix.pattern_for("file_path", value)
        self.assertEqual(pattern, "[file:name = 'drop.exe']")
        self.assertEqual(extra, "Full path: " + value)

    def test_unsupported_values(self):
        for ioc_type, value in (("pipe", "\\\\.\\pipe\\x"), ("command", "cmd /c x"), ("service", "svc"),
                                ("md5", "xyz"), ("sha256", fx.MD5), ("ip", "not-an-ip"), ("email", "no-at"),
                                ("domain", ""), ("domain", "a\x00b"), ("", "x")):
            with self.subTest(ioc_type=ioc_type, value=value):
                self.assertIsNone(_stix.pattern_for(ioc_type, value))

    def test_escape_value(self):
        self.assertEqual(_stix.escape_value("a\\b'c"), "a\\\\b\\'c")
        self.assertEqual(unescape(_stix.escape_value("x\\'y\\\\")), "x\\'y\\\\")


class StixBundleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = fx.temp_dir("stix")
        self.rep = fx.xss_report(self.tmp)

    def tearDown(self):
        fx.cleanup(self.tmp)

    def test_bundle_structure(self):
        bundle = _stix.build_bundle([self.rep])
        self.assertEqual(json.loads(_stix.bundle_json(bundle)), bundle)
        self.assertEqual(bundle["type"], "bundle")
        self.assertRegex(bundle["id"], ID_RE)
        self.assertTrue(bundle["id"].startswith("bundle--"))
        self.assertNotIn("spec_version", bundle)
        objects = bundle["objects"]
        ids = [o["id"] for o in objects]
        self.assertEqual(len(ids), len(set(ids)), "ids must be unique")
        for obj in objects:
            self.assertRegex(obj["id"], ID_RE)
            self.assertTrue(obj["id"].startswith(obj["type"] + "--"))
            self.assertEqual(obj["spec_version"], "2.1")

        (identity,) = by_type(bundle, "identity")
        self.assertEqual((identity["name"], identity["identity_class"]), ("ADAPT", "system"))
        (malware,) = by_type(bundle, "malware")
        self.assertIs(malware["is_family"], False)
        (file_obj,) = by_type(bundle, "file")
        self.assertEqual(malware["sample_refs"], [file_obj["id"]])
        self.assertEqual(file_obj["hashes"], {"MD5": fx.MD5, "SHA-1": fx.SHA1, "SHA-256": fx.SHA256})
        self.assertEqual(file_obj["name"], self.rep.sample.name)
        self.assertEqual(file_obj["id"], _stix.sco_id("file", {"hashes": {"MD5": fx.MD5},
                                                               "name": self.rep.sample.name}))
        self.assertIn("T1547.001", [r["external_id"] for r in malware.get("external_references", [])])

        for obj in objects:
            if obj["type"] in ("identity", "malware", "indicator", "relationship"):
                self.assertEqual(obj["created"], "2026-12-07T10:00:00.000Z")
                self.assertRegex(obj["modified"], TS_RE)
            if obj["type"] in ("malware", "indicator", "relationship"):
                self.assertEqual(obj["created_by_ref"], identity["id"])

        indicators = by_type(bundle, "indicator")
        expected = [i for i in self.rep.iocs if not i.whitelisted and i.type in _stix.SUPPORTED_TYPES]
        self.assertEqual(len(indicators), len(expected))
        self.assertGreaterEqual(len(indicators), 12)
        rels = by_type(bundle, "relationship")
        for ind in indicators:
            self.assertEqual((ind["pattern_type"], ind["pattern_version"]), ("stix", "2.1"))
            self.assertRegex(ind["valid_from"], TS_RE)
            self.assertEqual(ind["indicator_types"], ["malicious-activity"])
            self.assertTrue(0 <= ind["confidence"] <= 100)
            self.assertRegex(ind["pattern"], PATTERN_RE)
            mine = [r for r in rels if r["source_ref"] == ind["id"]]
            self.assertEqual(len(mine), 1)
            self.assertEqual((mine[0]["relationship_type"], mine[0]["target_ref"]), ("indicates", malware["id"]))
        self.assertEqual(len(rels), len(indicators))
        patterns = list(_stix.iter_patterns(bundle))
        self.assertFalse(any("microsoft.com" in p for p in patterns), "whitelisted IOC exported")
        self.assertFalse(any("pipe" in p or "calc" in p for p in patterns))
        # every literal unescapes back to the original value (escaping of ' and \ is correct)
        mutex = next(p for p in patterns if p.startswith("[mutex:name"))
        self.assertEqual(unescape(PATTERN_RE.match(mutex).group("lit")), "ADAPTTest_Mutex" + fx.XSS_IMG)
        ua = next(p for p in patterns if "User-Agent" in p)
        self.assertEqual(unescape(PATTERN_RE.match(ua).group("lit")), "ADAPTTest-Agent/1.0 'q' \\ " + fx.XSS_IMG)
        fp = next(i for i in indicators if i["pattern"].startswith("[file:name"))
        self.assertIn("Full path: C:\\Temp\\ADAPTTest's\\drop.exe", fp["description"])
        # every reference points to an object of the bundle
        for obj in objects:
            for key in ("created_by_ref", "source_ref", "target_ref"):
                if key in obj:
                    self.assertIn(obj[key], ids)
            for ref in obj.get("sample_refs", []):
                self.assertIn(ref, ids)

    def test_verdict_drives_indicator_types(self):
        for verdict, expected in (("suspicious", ["anomalous-activity"]), ("clean", ["unknown"])):
            self.rep.verdict = verdict
            bundle = _stix.build_bundle([self.rep])
            self.assertEqual({tuple(i["indicator_types"]) for i in by_type(bundle, "indicator")}, {tuple(expected)})

    def test_deterministic_ids(self):
        first = _stix.bundle_json(_stix.build_bundle([fx.xss_report(self.tmp)]))
        second = _stix.bundle_json(_stix.build_bundle([fx.xss_report(self.tmp)]))
        self.assertEqual(first, second)
        # through report.json (what `adapt report <report.json>` does)
        path = self.tmp / "report.json"
        path.write_text(self.rep.to_json(), encoding="utf-8")
        reloaded = AnalysisReport.load(path)
        self.assertEqual(_stix.bundle_json(_stix.build_bundle([reloaded])), first)
        # and through the plugin: regenerated files are byte-identical
        cfg = fx.config()
        ctx = fx.make_ctx(self.rep, self.tmp, cfg)
        CsvIocs(cfg).write(ctx)
        one = (self.tmp / "iocs.stix.json").read_bytes()
        csv_one = (self.tmp / "iocs.csv").read_bytes()
        CsvIocs(cfg).write(fx.make_ctx(reloaded, self.tmp, cfg))
        self.assertEqual((self.tmp / "iocs.stix.json").read_bytes(), one)
        self.assertEqual((self.tmp / "iocs.csv").read_bytes(), csv_one)

    def test_ids_depend_on_content(self):
        a = _stix.build_bundle([self.rep])
        other = fx.xss_report(self.tmp, "_other", SHA256_B)
        b = _stix.build_bundle([other])
        self.assertNotEqual(a["id"], b["id"])
        self.assertNotEqual(by_type(a, "malware")[0]["id"], by_type(b, "malware")[0]["id"])
        # the same indicator gets the same id for every sample (dedup across reports / tools runs)
        dom = "[domain-name:value = 'evil.example']"
        ia = next(i["id"] for i in by_type(a, "indicator") if i["pattern"] == dom)
        ib = next(i["id"] for i in by_type(b, "indicator") if i["pattern"] == dom)
        self.assertEqual(ia, ib)

    def test_minimal_report(self):
        rep = AnalysisReport(sample=Sample(path="x", name="ADAPTTest_reports_min.bin"))
        rep.meta = {"started": "2026-12-07T10:00:00Z"}
        rep.iocs = [IOC(type="domain", value="min.example", sources=["static:strings"])]
        bundle = _stix.build_bundle([rep])
        self.assertEqual(sorted(o["type"] for o in bundle["objects"]),
                         ["identity", "indicator", "malware", "relationship"])
        self.assertEqual(by_type(bundle, "malware")[0]["name"], "ADAPTTest_reports_min.bin")


class BatchTests(unittest.TestCase):
    def setUp(self):
        self.batch = fx.temp_dir("csvbatch")
        self.s1, self.s2 = self.batch / "s1", self.batch / "s2"
        self.cfg = fx.config()
        self.ctx1 = fx.make_ctx(fx.xss_report(self.s1, "_one", fx.SHA256), self.s1, self.cfg)
        self.ctx2 = fx.make_ctx(fx.xss_report(self.s2, "_two", SHA256_B), self.s2, self.cfg)

    def tearDown(self):
        fx.cleanup(self.batch)

    def test_combined_files(self):
        written = CsvIocs(self.cfg).write_batch([self.ctx1, self.ctx2], str(self.batch))
        self.assertEqual(written, [str(self.batch / "iocs.csv"), str(self.batch / "iocs.stix.json")])
        header, rows = read_csv(self.batch / "iocs.csv")
        self.assertEqual(header, CSV_COLUMNS + BATCH_EXTRA_COLUMNS)
        self.assertEqual({r["sample_sha256"] for r in rows}, {fx.SHA256, SHA256_B})
        self.assertEqual({r["sample_name"] for r in rows},
                         {self.ctx1.report.sample.name, self.ctx2.report.sample.name})
        per_sample = len([i for i in self.ctx1.report.iocs if not i.whitelisted])
        self.assertEqual(len(rows), 2 * per_sample)

        bundle = json.loads((self.batch / "iocs.stix.json").read_text(encoding="utf-8"))
        self.assertEqual(len(by_type(bundle, "identity")), 1)
        malware = by_type(bundle, "malware")
        self.assertEqual(len(malware), 2)
        indicators = by_type(bundle, "indicator")
        self.assertEqual(len({i["id"] for i in indicators}), len(indicators))
        dom = next(i for i in indicators if i["pattern"] == "[domain-name:value = 'evil.example']")
        targets = sorted(r["target_ref"] for r in by_type(bundle, "relationship") if r["source_ref"] == dom["id"])
        self.assertEqual(targets, sorted(m["id"] for m in malware))
        self.assertIn("_one", dom["description"])
        self.assertIn("_two", dom["description"])
        # regeneration is deterministic
        before = (self.batch / "iocs.stix.json").read_bytes()
        CsvIocs(self.cfg).write_batch([self.ctx1, self.ctx2], str(self.batch))
        self.assertEqual((self.batch / "iocs.stix.json").read_bytes(), before)

    def test_empty_batch(self):
        self.assertEqual(CsvIocs(self.cfg).write_batch([], str(self.batch)), [])


if __name__ == "__main__":
    unittest.main()
