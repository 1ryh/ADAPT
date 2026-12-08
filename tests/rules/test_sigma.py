"""Tests for the Sigma rule generator (adapt/plugins/rules/sigma_rules.py).

Run:  .\\.venv\\Scripts\\python.exe -m unittest tests.rules.test_sigma -v
      .\\.venv\\Scripts\\python.exe tests\\run_all.py rules -v
"""

from __future__ import annotations

import datetime
import re
import sys
import unittest
import uuid
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.rules import _rules_fixtures as F  # noqa: E402
from adapt.plugins.rules import sigma_rules as SG  # noqa: E402
from adapt.plugins.rules.sigma_rules import SigmaRuleGenerator  # noqa: E402

try:
    import yaml  # type: ignore
except Exception:  # pragma: no cover - optional dependency
    yaml = None

PYSIGMA_CACHE = Path.home() / ".cache" / "pysigma"
CACHE_EXISTED = PYSIGMA_CACHE.exists()
try:
    import sigma.collection  # type: ignore  # noqa: F401
    HAVE_PYSIGMA = True
except Exception:  # pragma: no cover - optional dependency
    HAVE_PYSIGMA = False

EXPECTED_KEYS = ["process_creation", "process_hashes", "registry_set", "file_event", "dns_query",
                 "network_connection", "ps_script", "pipe_created"]
DOC_KEYS = ["title", "id", "status", "description", "author", "date", "tags", "logsource", "detection",
            "falsepositives", "level"]
TAG_RE = re.compile(r"^(?:attack\.(?:t\d{4}(?:\.\d{3})?|[a-z][a-z-]+)|tlp\.[a-z]+)$")
DROP_AGNOSTIC = r"\AppData\Roaming\ADAPTTest_rules_drop.exe"
CFG_AGNOSTIC = r"\AppData\Roaming\ADAPTTest\cfg.dat"
EXCLUDED_VALUES = (r"\cmd.exe", r"\whoami.exe", r"\conhost.exe", r"\svchost.exe", "UserAssist",
                   F.WHITELISTED_DOMAIN, "192.168.1.1", "23.1.2.3", "ADAPTNoiseScript", "Microsoft-CryptoAPI")


def selections(detection: dict) -> list:
    return [value for key, value in detection.items() if key != "condition"]


@unittest.skipIf(yaml is None, "PyYAML is not installed")
class SigmaGeneratorTests(F.RulesTestCase):

    def pe_rules(self, settings=None, options=None, verdict=None):
        rep = F.build_pe_report(self.tmp)
        if verdict is not None:
            rep.verdict, rep.score = verdict
        gen, ctx, rules = self.run_gen(SigmaRuleGenerator, rep, settings, options)
        return rep, gen, rules

    def docs(self, rules) -> dict:
        return {r.extra["key"]: yaml.safe_load(r.content) for r in rules}

    def doc(self, rules, key: str) -> dict:
        found = [r for r in rules if r.extra["key"] == key]
        self.assertEqual(len(found), 1, [r.name for r in rules])
        return yaml.safe_load(found[0].content)

    # ------------------------------------------------------------ structure
    def test_rule_set_and_required_fields(self):
        rep, gen, rules = self.pe_rules()
        sha = rep.sample.sha256
        self.assertEqual([r.extra["key"] for r in rules], EXPECTED_KEYS)
        self.assertEqual([r.name for r in rules], [f"ADAPT_ADAPTTest_rules_sample_{sha[:8]}_{k}" for k in EXPECTED_KEYS])
        for rule in rules:
            with self.subTest(rule=rule.name):
                key = rule.extra["key"]
                doc = yaml.safe_load(rule.content)
                self.assertEqual(rule.rule_type, "sigma")
                self.assertEqual(list(doc), DOC_KEYS)
                self.assertTrue(doc["title"].startswith(f"ADAPT ADAPTTest_rules_sample ({sha[:8]}) - "))
                self.assertLessEqual(len(doc["title"]), 100)
                expected_id = str(uuid.uuid5(SG.ID_NAMESPACE, f"{sha}:{key}"))
                self.assertEqual(doc["id"], expected_id)
                self.assertEqual(rule.extra["id"], expected_id)
                self.assertEqual(doc["status"], "experimental")
                self.assertIn(sha, doc["description"])
                self.assertEqual(doc["author"], "ADAPT automated analysis")
                self.assertIsInstance(doc["date"], datetime.date)
                self.assertRegex(rule.content, r"(?m)^date: \d{4}-\d{2}-\d{2}$")
                self.assertIn("tlp.clear", doc["tags"])
                for tag in doc["tags"]:
                    self.assertRegex(tag, TAG_RE)
                category = "process_creation" if key == "process_hashes" else key
                self.assertEqual(doc["logsource"], {"product": "windows", "category": category})
                self.assertEqual(rule.extra["category"], category)
                self.assertIn("condition", doc["detection"])
                self.assertIsInstance(doc["falsepositives"], list)
                self.assertTrue(doc["falsepositives"])
                self.assertEqual(doc["level"], "high")
                self.assertEqual(rule.extra["sha256"], sha)
                self.assertTrue(rule.based_on)
        self.assertEqual([w for w in rep.warnings if "sigma_rules" in str(w)], [])

    def test_noise_whitelisted_and_private_values_are_excluded(self):
        rep, gen, rules = self.pe_rules()
        for rule in rules:
            self.assertNoMarkers(rule.content, EXCLUDED_VALUES)

    def test_deterministic_output(self):
        rep, gen, first = self.pe_rules()
        rep, gen, second = self.pe_rules()
        self.assertEqual([r.content for r in first], [r.content for r in second])
        ids = [r.extra["id"] for r in first]
        self.assertEqual(len(ids), len(set(ids)))

    # ----------------------------------------------------------- detections
    def test_process_creation_detection(self):
        rep, gen, rules = self.pe_rules()
        det = self.doc(rules, "process_creation")["detection"]
        self.assertEqual(det["condition"], "1 of selection_*")
        self.assertTrue(all(k.startswith("selection_") for k in det if k != "condition"))
        sels = selections(det)
        ps = [s for s in sels if s.get("Image|endswith") == "\\powershell.exe"]
        self.assertEqual(len(ps), 1, sels)
        fragment = ps[0]["CommandLine|contains"]
        self.assertTrue(F.PS_ENCODED.startswith(fragment), fragment)
        self.assertGreaterEqual(len(fragment), 16)
        self.assertCountEqual([s for s in sels if s is not ps[0]], [
            {"Image|endswith": "\\ADAPTTest_rules_sample.exe"},
            {"Image|endswith": "\\schtasks.exe", "CommandLine|contains|all": [DROP_AGNOSTIC, F.TASK]},
            {"Image|endswith": DROP_AGNOSTIC},
            {"OriginalFileName": F.ORIGINAL_NAME},
        ])

    def test_process_hashes_detection(self):
        rep, gen, rules = self.pe_rules()
        doc = self.doc(rules, "process_hashes")
        dsha = F.sha256_bytes(F.dropped_bytes())
        s = rep.sample
        self.assertEqual(doc["detection"], {
            "selection": {"Hashes|contains": [f"SHA256={s.sha256.upper()}", f"SHA1={s.sha1.upper()}",
                                              f"MD5={s.md5.upper()}", f"SHA256={dsha.upper()}"]},
            "condition": "selection"})
        self.assertEqual(doc["level"], "high")

    def test_registry_detection(self):
        rep, gen, rules = self.pe_rules()
        doc = self.doc(rules, "registry_set")
        det = doc["detection"]
        self.assertEqual(det["condition"], "1 of selection_*")
        self.assertCountEqual(selections(det), [
            {"TargetObject|endswith": r"\Software\Microsoft\Windows\CurrentVersion\Run\ADAPTTest_rules_Run",
             "Details|contains": DROP_AGNOSTIC},
            {"TargetObject|endswith": r"\Software\ADAPTTest\Config\Enabled", "Details": "DWORD (0x00000001)"},
        ])
        for tag in ("attack.persistence", "attack.privilege-escalation", "attack.t1112", "attack.t1547.001"):
            self.assertIn(tag, doc["tags"])

    def test_file_dns_network_script_and_pipe_detections(self):
        rep, gen, rules = self.pe_rules()
        docs = self.docs(rules)
        self.assertEqual(docs["file_event"]["detection"], {
            "selection": {"TargetFilename|endswith": [DROP_AGNOSTIC, CFG_AGNOSTIC]}, "condition": "selection"})
        self.assertEqual(docs["dns_query"]["detection"], {
            "selection": {"QueryName": [F.DOMAIN, F.WWW_DOMAIN]}, "condition": "selection"})
        self.assertEqual(docs["network_connection"]["detection"], {
            "selection": {"Initiated": "true"},
            "dst_host": {"DestinationHostname": [F.DOMAIN, F.WWW_DOMAIN]},
            "dst_ip": {"DestinationIp": F.PUBLIC_IP},
            "condition": "selection and 1 of dst_*"})
        self.assertIn("Initiated: 'true'", [r for r in rules if r.extra["key"] == "network_connection"][0].content)
        script = docs["ps_script"]["detection"]
        self.assertEqual(script["condition"], "selection")
        snippets = script["selection"]["ScriptBlockText|contains|all"]
        self.assertEqual(len(snippets), 3)
        for snippet in snippets:
            self.assertIn(snippet, F.PS_SCRIPT)
        self.assertTrue(any("DownloadString" in snippet for snippet in snippets))
        self.assertIn("attack.t1059.001", docs["ps_script"]["tags"])
        self.assertIn("contacted by the sample, as observed by ADAPT", docs["dns_query"]["description"])
        self.assertEqual(docs["pipe_created"]["detection"], {
            "selection": {"PipeName": "\\ADAPTTest_rules_pipe"}, "condition": "selection"})

    # --------------------------------------------------------- render/pySigma
    def test_render_file(self):
        rep, gen, rules = self.pe_rules()
        text = gen.render_file(rules, header="# ADAPTTest Sigma header")
        self.assertTrue(text.startswith("# ADAPTTest Sigma header\n"))
        self.assertTrue(text.endswith("\n"))
        self.assertEqual(text.count("\n---\n"), len(rules) - 1)
        docs = list(yaml.safe_load_all(text))
        self.assertEqual([d["id"] for d in docs], [r.extra["id"] for r in rules])
        self.assertEqual(gen.render_file([], header="# h"), "# h\n")

    def test_two_samples_combined(self):
        rep1 = F.build_pe_report(self.tmp)
        rep2 = F.build_pe_report(self.tmp, "ADAPTTest_rules_sample2.exe", "B")
        gen, ctx, rules1 = self.run_gen(SigmaRuleGenerator, rep1)
        gen, ctx, rules2 = self.run_gen(SigmaRuleGenerator, rep2)
        combined = rules1 + rules2
        self.assertEqual(len({r.name for r in combined}), len(combined))
        self.assertEqual(len({r.extra["id"] for r in combined}), len(combined))
        if HAVE_PYSIGMA:
            ok, message = SG.validate_sigma(gen.render_file(combined, header="# combined"))
            self.assertIs(ok, True, message)

    @unittest.skipUnless(HAVE_PYSIGMA, "pySigma is not installed")
    def test_pysigma_validation(self):
        rep, gen, rules = self.pe_rules()
        for rule in rules:
            self.assertIs(rule.validated, True, f"{rule.name}: {rule.validation_message}")
            self.assertIn("valid", rule.validation_message)
        text = gen.render_file(rules)
        self.assertEqual(SG.validate_sigma(text), (True, "valid (pySigma parser and validators)"))
        from sigma.collection import SigmaCollection  # type: ignore
        self.assertEqual(len(SigmaCollection.from_yaml(text).rules), len(rules))
        ok, message = SG.validate_sigma("title: [unclosed")
        self.assertIs(ok, False)
        self.assertTrue(message.startswith("parse error"), message)
        no_detection = ("title: ADAPTTest broken rule\nid: 4c3d1a52-6f0e-4d47-9a51-0c3c3b0e0f01\nstatus: test\n"
                        "logsource:\n    product: windows\n    category: process_creation\nlevel: high\n")
        ok, message = SG.validate_sigma(no_detection)
        self.assertIs(ok, False, message)

    def test_without_pysigma(self):
        with mock.patch.dict(sys.modules, {"sigma.collection": None}):
            ok, message = SG.validate_sigma("title: x\n")
            self.assertIsNone(ok)
            self.assertIn("not available", message)
            rep, gen, rules = self.pe_rules()
        self.assertEqual(len(rules), len(EXPECTED_KEYS))
        for rule in rules:
            self.assertIsNone(rule.validated)
            self.assertIn("not available", rule.validation_message)

    # ------------------------------------------------------------- settings
    def test_settings(self):
        rep, gen, rules = self.pe_rules(settings={
            "rules.sigma.level": "critical", "rules.sigma.status": "test", "rules.author": "ADAPTTest Author",
            "rules.reference": "https://adapttest.invalid/ref", "rules.tlp": "TLP:AMBER"})
        self.assertEqual(len(rules), len(EXPECTED_KEYS))
        for rule in rules:
            doc = yaml.safe_load(rule.content)
            self.assertEqual(list(doc)[:6], ["title", "id", "status", "description", "references", "author"])
            self.assertEqual(doc["references"], ["https://adapttest.invalid/ref"])
            self.assertEqual(doc["level"], "critical")
            self.assertEqual(doc["status"], "test")
            self.assertEqual(doc["author"], "ADAPTTest Author")
            self.assertIn("tlp.amber", doc["tags"])
            self.assertNotIn("tlp.clear", doc["tags"])
        if HAVE_PYSIGMA:
            ok, message = SG.validate_sigma(gen.render_file(rules))
            self.assertIs(ok, True, message)

    def test_invalid_level_and_status_fall_back(self):
        rep, gen, rules = self.pe_rules(settings={"rules.sigma.level": "extreme", "rules.sigma.status": "bogus"})
        self.assertTrue(rules)
        for doc in self.docs(rules).values():
            self.assertEqual(doc["level"], "high")
            self.assertEqual(doc["status"], "experimental")

    def test_level_follows_verdict(self):
        rep, gen, rules = self.pe_rules(verdict=("clean", 0))
        self.assertEqual({d["level"] for d in self.docs(rules).values()}, {"informational"})
        rep, gen, rules = self.pe_rules(verdict=("suspicious", 50))
        self.assertEqual({d["level"] for d in self.docs(rules).values()}, {"medium"})
        rep, gen, rules = self.pe_rules(verdict=("unknown", 10))
        self.assertEqual({d["level"] for d in self.docs(rules).values()}, {"low"})
        rep, gen, rules = self.pe_rules(verdict=("clean", 0), options={"level_by_verdict": False})
        self.assertEqual({d["level"] for d in self.docs(rules).values()}, {"high"})

    def test_validation_can_be_disabled(self):
        rep, gen, rules = self.pe_rules(settings={"rules.sigma.validate": False})
        self.assertEqual(len(rules), len(EXPECTED_KEYS))
        for rule in rules:
            self.assertIsNone(rule.validated)
            self.assertIn("disabled", rule.validation_message)

    def test_category_options(self):
        rep, gen, rules = self.pe_rules(options={"categories": ["dns_query"]})
        self.assertEqual([r.extra["key"] for r in rules], ["dns_query"])
        rep, gen, rules = self.pe_rules(options={"include_hash_rule": False})
        self.assertEqual([r.extra["key"] for r in rules], [k for k in EXPECTED_KEYS if k != "process_hashes"])

    # ------------------------------------------------------- other reports
    def test_script_report(self):
        rep = F.build_script_report(self.tmp)
        gen, ctx, rules = self.run_gen(SigmaRuleGenerator, rep)
        docs = self.docs(rules)
        self.assertEqual(list(docs), ["dns_query", "network_connection", "ps_script"])
        self.assertEqual({d["level"] for d in docs.values()}, {"medium"})
        self.assertEqual(docs["dns_query"]["detection"]["selection"], {"QueryName": F.DOMAIN})
        self.assertEqual(docs["network_connection"]["detection"]["condition"], "selection and dst_host")
        self.assertEqual(docs["ps_script"]["detection"]["selection"], {"ScriptBlockText|contains": F.SCRIPT_DECODED})
        for key in ("dns_query", "network_connection"):     # IOC fallback: "referenced", not "contacted"
            self.assertIn("referenced by the sample (network IOCs; no traffic was observed), as found by ADAPT",
                          docs[key]["description"])
        for rule in rules:
            self.assertNoMarkers(rule.content)
        gen, ctx, rules = self.run_gen(SigmaRuleGenerator, F.build_script_report(self.tmp),
                                       options={"ioc_fallback": False})
        self.assertEqual([r.extra["key"] for r in rules], ["ps_script"])

    def test_empty_report(self):
        rep = F.build_empty_report(self.tmp)
        gen, ctx, rules = self.run_gen(SigmaRuleGenerator, rep)
        self.assertEqual(rules, [])
        self.assertEqual([w for w in rep.warnings if "sigma_rules" in str(w)], [])


class SigmaHelperTests(unittest.TestCase):

    ESCAPES = {
        "C:\\Windows\\*.exe": "C:\\Windows\\\\\\*.exe",
        "what?": "what\\?",
        "trailing\\": "trailing\\\\",
        "\\\\server\\share": "\\\\\\server\\share",
        "a\\*b": "a\\\\\\*b",
        "C:\\Users\\Public\\x.exe": "C:\\Users\\Public\\x.exe",
        "plain value": "plain value",
    }

    def test_escape_round_trip(self):
        for raw, escaped in self.ESCAPES.items():
            with self.subTest(raw=raw):
                self.assertEqual(SG.sigma_escape(raw), escaped)
                self.assertEqual(SG.sigma_unescape(escaped), raw)
        self.assertEqual(SG.sigma_escape(None), "")

    def test_verdict_level(self):
        table = {
            "high": {"malicious": "high", "suspicious": "medium", "unknown": "low", "clean": "informational",
                     "benign": "informational", "": "low", None: "low", "MALICIOUS": "high"},
            "critical": {"malicious": "critical", "suspicious": "high", "unknown": "low", "clean": "informational"},
            "medium": {"malicious": "medium", "suspicious": "low", "unknown": "low", "clean": "informational"},
            "low": {"malicious": "low", "suspicious": "low", "unknown": "low", "clean": "informational"},
            "informational": {"malicious": "informational", "suspicious": "informational",
                              "unknown": "informational", "clean": "informational"},
            "bogus": {"malicious": "high", "suspicious": "medium", "clean": "informational"},
        }
        for level, rows in table.items():
            for verdict, expected in rows.items():
                with self.subTest(level=level, verdict=verdict):
                    self.assertEqual(SG.verdict_level(level, verdict), expected)


class ZZEnvironmentTests(unittest.TestCase):
    """Runs last: the generator must not create pySigma's MITRE cache in the user profile."""

    def test_no_pysigma_cache_created(self):
        if not CACHE_EXISTED:
            self.assertFalse(PYSIGMA_CACHE.exists(), f"{PYSIGMA_CACHE} was created by the tests")


if __name__ == "__main__":
    unittest.main()
