"""The bundled ATT&CK-mapped signature packs in adapt/resources/signatures load cleanly and are calibrated."""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

import yaml

if str(Path(__file__).resolve().parents[2]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tests.signatures._helpers import BUNDLED_DIR, PACK_PREFIX, SignatureTestCase, Y  # noqa: E402

ID_RE = re.compile(r"^ADAPT-(PERS|EXEC|DEF|DISC|CRED|COLL|C2|IMP)-\d{3}$")
TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
CATEGORIES = {"persistence", "execution", "defense_evasion", "privilege_escalation", "discovery", "credential_access",
              "collection", "command_and_control", "exfiltration", "impact", "lateral_movement", "initial_access"}


def pack_files() -> list[Path]:
    return sorted(BUNDLED_DIR.glob("*.yaml"))


def raw_signatures(path: Path) -> list[dict]:
    return yaml.safe_load(path.read_text(encoding="utf-8"))["signatures"]


class BundledPackTests(SignatureTestCase):
    def test_pack_files_present(self):
        self.assertEqual({p.stem for p in pack_files()}, set(PACK_PREFIX))
        self.assertEqual(list(BUNDLED_DIR.glob("*.yml")), [])

    def test_all_signatures_load_without_warnings(self):
        sigs, warnings = Y.load_signatures([BUNDLED_DIR])
        self.assertEqual(warnings, [])
        self.assertGreaterEqual(len(sigs), 60)
        self.assertLessEqual(len(sigs), 80)
        ids = []
        for path in pack_files():
            parsed, errors = Y.parse_file(path)
            self.assertEqual(errors, [], path.name)
            self.assertGreater(len(parsed), 0, path.name)
            self.assertEqual(len(parsed), len(raw_signatures(path)), path.name)
            ids += [s.id for s in parsed]
        self.assertEqual(len(ids), len(set(ids)), "duplicate signature ids")
        self.assertEqual(sorted(ids), sorted(s.id for s in sigs))

    def test_ids_and_metadata(self):
        for path in pack_files():
            for sig in Y.parse_file(path)[0]:
                with self.subTest(sig.id):
                    self.assertRegex(sig.id, ID_RE)
                    self.assertEqual(sig.id.split("-")[1], PACK_PREFIX[path.stem])
                    self.assertTrue(sig.enabled)
                    self.assertTrue(sig.name and sig.description)
                    self.assertGreater(len(sig.description), 30)
                    self.assertIn(sig.category, CATEGORIES)
                    self.assertTrue(sig.mitre)
                    for tid in sig.mitre:
                        self.assertRegex(tid, TECHNIQUE_RE)
                    self.assertTrue(1 <= sig.severity <= 10)

    def test_regexes_compile_and_no_noise_opt_in(self):
        for path in pack_files():
            for entry in raw_signatures(path):
                with self.subTest(entry.get("id")):
                    self.assertNotIn("include_noise", entry)
                    for cond in entry["conditions"]:
                        self.assertNotIn("include_noise", cond)
                        blocks = [cond] + (cond.get("exclude") if isinstance(cond.get("exclude"), list)
                                           else [cond["exclude"]] if cond.get("exclude") else [])
                        for block in blocks:
                            patterns = block.get("regex", [])
                            for pattern in patterns if isinstance(patterns, list) else [patterns]:
                                re.compile(pattern, re.IGNORECASE)

    def test_calibration(self):
        by_pack = {path.stem: Y.parse_file(path)[0] for path in pack_files()}
        for sig in by_pack["discovery"]:
            self.assertIn(sig.severity, (2, 3), sig.id)
        for sig in by_pack["persistence"]:
            self.assertIn(sig.severity, (6, 7), sig.id)
        sev = {s.id: s.severity for sigs in by_pack.values() for s in sigs}
        self.assertEqual(sev["ADAPT-IMP-001"], 9)  # shadow copies deleted
        self.assertEqual(sev["ADAPT-CRED-001"], 9)  # LSASS dump
        for sigs in by_pack.values():
            for sig in sigs:
                capability = [c for c in sig.conditions if c.field in ("import", "api")]
                if not capability:
                    continue
                with self.subTest(sig.id):
                    self.assertLessEqual(sig.severity, 3)
                    for cond in capability:
                        self.assertTrue(cond.min_count >= 2 or sig.match == "all" or sig.min_count >= 2)

    def test_format_documented_in_each_file(self):
        for path in pack_files():
            text = path.read_text(encoding="utf-8")
            with self.subTest(path.name):
                self.assertTrue(text.startswith("#"))
                header = text.split("\nsignatures:", 1)[0]
                self.assertIn("Format (docs/PLUGIN_DEVELOPMENT.md section 5)", header)
                for word in ("equals", "contains", "startswith", "endswith", "regex", "exclude", "action",
                             "min_count", "include_noise", "match"):
                    self.assertIn(word, header)


if __name__ == "__main__":
    unittest.main()
