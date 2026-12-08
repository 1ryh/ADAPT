"""YAML signature loading: validation warnings, broken files, mtime cache, overrides, file formats, options."""

from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from unittest import mock

if str(Path(__file__).resolve().parents[2]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tests.signatures._helpers import (BUNDLED_DIR, SignatureTestCase, Y, add_cmd, add_dns, add_root,  # noqa: E402
                                       make_report, patch_signature_dirs)

VALID = """
  - id: {sid}
    name: valid signature {sid}
    severity: {sev}
    conditions:
      - field: command
        contains: 'ADAPTTest_valid'
"""

INVALID_YAML = "signatures:" + VALID.format(sid="T-VALID-1", sev=3) + r"""
  - id: T-BAD-SEV
    name: severity out of range
    severity: 11
    conditions: [{field: command, contains: x}]
  - id: T-BAD-FIELD
    name: unknown field
    severity: 3
    conditions: [{field: process.colour, contains: x}]
  - id: T-BAD-REGEX
    name: regex does not compile
    severity: 3
    conditions: [{field: command, regex: '(['}]
  - id: T-BAD-OP
    name: unknown operator key
    severity: 3
    conditions: [{field: command, like: x}]
  - id: T-NO-NAME
    severity: 3
    conditions: [{field: command, contains: x}]
  - id: T-BAD-ACTION-FIELD
    name: action on a field without actions
    severity: 3
    conditions: [{field: command, contains: x, action: created}]
  - id: T-BAD-ACTION
    name: unknown registry action
    severity: 3
    conditions: [{field: registry.key, contains: x, action: exploded}]
  - id: T-BAD-MIN
    name: min_count zero
    severity: 3
    conditions: [{field: command, contains: x, min_count: 0}]
  - id: T-BAD-MITRE
    name: malformed ATT&CK id
    severity: 3
    mitre: [X1234]
    conditions: [{field: command, contains: x}]
  - id: T-NO-OPERATOR
    name: condition without an operator
    severity: 3
    conditions: [{field: command}]
  - id: T-NO-CONDITIONS
    name: no conditions
    severity: 3
  - id: T-BAD-EXCL-FIELD
    name: exclude field of another event type
    severity: 3
    conditions: [{field: registry.key, contains: x, exclude: {field: command, contains: y}}]
  - id: T-BAD-MATCH
    name: unknown match mode
    severity: 3
    match: most
    conditions: [{field: command, contains: x}]
  - id: T-BAD-NOISE
    name: include_noise must be a boolean
    severity: 3
    include_noise: 'yes'
    conditions: [{field: command, contains: x}]
  - id: T-EMPTY-VALUE
    name: empty operator value
    severity: 3
    conditions: [{field: command, contains: ''}]
  - name: missing id
    severity: 3
    conditions: [{field: command, contains: x}]
""" + VALID.format(sid="T-VALID-2", sev=4)

BAD = {
    "T-BAD-SEV": "'severity' must be an integer 1..10",
    "T-BAD-FIELD": "unknown field 'process.colour'",
    "T-BAD-REGEX": "invalid regex",
    "T-BAD-OP": "unknown key(s) ['like']",
    "T-NO-NAME": "'name' is required",
    "T-BAD-ACTION-FIELD": "'action' is only valid for registry.* and file.path",
    "T-BAD-ACTION": "unknown action(s) ['exploded']",
    "T-BAD-MIN": "'min_count' must be an integer >= 1",
    "T-BAD-MITRE": "invalid MITRE ATT&CK id",
    "T-NO-OPERATOR": "needs at least one operator",
    "T-NO-CONDITIONS": "'conditions' must be a non-empty list",
    "T-BAD-EXCL-FIELD": "is not an attribute of the same event",
    "T-BAD-MATCH": "'match' must be 'any' or 'all'",
    "T-BAD-NOISE": "'include_noise' must be true or false",
    "T-EMPTY-VALUE": "must not be empty",
}


def command_report(command: str = "cmd.exe /c echo ADAPTTest_valid"):
    rep = make_report()
    add_cmd(rep, command)
    return rep


class ValidationTests(SignatureTestCase):
    def test_invalid_signatures_are_skipped_with_warnings(self):
        found, ctx = self.run_yaml(command_report(), INVALID_YAML)
        self.assertEqual(set(found), {"T-VALID-1", "T-VALID-2"})
        warnings = ctx.report.warnings
        self.assertEqual(len(warnings), len(BAD) + 1, warnings)
        for sid, reason in BAD.items():
            hits = [w for w in warnings if f"'{sid}'" in w]
            self.assertEqual(len(hits), 1, (sid, warnings))
            self.assertIn("ADAPTTest_sigs.yaml", hits[0])
            self.assertIn("skipped", hits[0])
            self.assertIn(reason, hits[0])
        self.assertTrue(any("'id' is required" in w for w in warnings))

    def test_parse_file_reports_errors(self):
        path = self.write("ADAPTTest_parse.yaml", INVALID_YAML)
        sigs, errors = Y.parse_file(path)
        self.assertEqual([s.id for s in sigs], ["T-VALID-1", "T-VALID-2"])
        self.assertEqual(len(errors), len(BAD) + 1)

    def test_broken_files_never_fatal(self):
        self.write("sigdir/ADAPTTest_a_broken.yaml", "signatures:\n  - id: T-BROKEN\n    name: [unclosed\n")
        self.write("sigdir/ADAPTTest_b_scalar.yaml", "just a string\n")
        self.write("sigdir/ADAPTTest_c_mapping.yaml", "signatures: {id: T-NOT-A-LIST}\n")
        self.write("sigdir/ADAPTTest_d_good.yaml", "signatures:" + VALID.format(sid="T-GOOD", sev=2))
        found, ctx = self.run_yaml(command_report(), dirs=[self.tmp / "sigdir"])
        self.assertEqual(set(found), {"T-GOOD"})
        warnings = ctx.report.warnings
        self.assertEqual(len(warnings), 3, warnings)
        self.assertIn("YAML signature file ADAPTTest_a_broken.yaml could not be loaded", warnings[0])
        self.assertIn("ADAPTTest_b_scalar.yaml could not be loaded", warnings[1])
        self.assertIn("'signatures' must be a list", warnings[2])


class CacheTests(SignatureTestCase):
    def test_unchanged_files_are_not_reparsed(self):
        path = self.write("sigdir/ADAPTTest_cache.yaml", "signatures:" + VALID.format(sid="T-CACHE", sev=3))
        real = Y.parse_file
        with mock.patch.object(Y, "parse_file", side_effect=real) as parse:
            first, _ = Y.load_signatures([path.parent])
            second, _ = Y.load_signatures([path.parent])
            self.assertEqual(parse.call_count, 1)
            self.assertIs(first[0], second[0])
            # same size, later modification time -> parsed again
            path.write_text("signatures:" + VALID.format(sid="T-CACHE", sev=7), encoding="utf-8")
            st = path.stat()
            os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))
            third, _ = Y.load_signatures([path.parent])
            self.assertEqual(parse.call_count, 2)
            self.assertEqual(third[0].severity, 7)
            Y.clear_cache()
            Y.load_signatures([path.parent])
            self.assertEqual(parse.call_count, 3)


class OverrideTests(SignatureTestCase):
    def setUp(self):
        super().setUp()
        self.bundled = self.write("bundled/ADAPTTest_pack.yaml", "signatures:"
                                  + VALID.format(sid="T-OVR-1", sev=3)
                                  + VALID.format(sid="T-OVR-2", sev=4)
                                  + VALID.format(sid="T-OVR-3", sev=2)).parent
        self.user = self.write("user/ADAPTTest_user.yaml", r"""
            signatures:
              - id: T-OVR-1
                name: user version
                severity: 6
                conditions:
                  - field: command
                    contains: 'ADAPTTest_valid'
              - id: T-OVR-2
                enabled: false
            """).parent

    def test_later_folder_overrides_and_disables(self):
        found, ctx = self.run_yaml(command_report(), dirs=[self.bundled, self.tmp / "ADAPTTest_missing", self.user])
        self.assertEqual(set(found), {"T-OVR-1", "T-OVR-3"})
        self.assertEqual((found["T-OVR-1"].name, found["T-OVR-1"].severity), ("user version", 6))
        self.assertEqual(found["T-OVR-1"].source, "yaml:ADAPTTest_user.yaml")
        self.assertEqual(found["T-OVR-3"].source, "yaml:ADAPTTest_pack.yaml")
        self.assertEqual(ctx.report.warnings, [])

    def test_order_matters(self):
        found, _ = self.run_yaml(command_report(), dirs=[self.user, self.bundled])
        self.assertEqual(set(found), {"T-OVR-1", "T-OVR-2", "T-OVR-3"})
        self.assertEqual(found["T-OVR-1"].severity, 3)

    def test_user_folder_overrides_bundled_pack(self):
        user = self.write("user2/ADAPTTest_signatures_user.yaml", r"""
            - id: ADAPT-C2-001
              name: ADAPTTest user override of the reserved-TLD signature
              severity: 1
              conditions:
                - field: network.domain
                  endswith: '.invalid'
            - id: ADAPT-IMP-001
              enabled: false
            """).parent
        rep = make_report()
        add_root(rep)
        add_dns(rep, "adapttest.invalid", rcode="NXDOMAIN", pid=4000, attributed=True)
        add_cmd(rep, "vssadmin.exe delete shadows /all /quiet", pid=4000)
        found, _ = self.run_yaml(rep, dirs=[BUNDLED_DIR])
        self.assertEqual(found["ADAPT-IMP-001"].severity, 9)
        self.assertGreater(found["ADAPT-C2-001"].severity, 1)
        found, ctx = self.run_yaml(rep, dirs=[BUNDLED_DIR, user])
        self.assertEqual(found["ADAPT-C2-001"].severity, 1)
        self.assertEqual(found["ADAPT-C2-001"].source, "yaml:ADAPTTest_signatures_user.yaml")
        self.assertNotIn("ADAPT-IMP-001", found)
        self.assertEqual(ctx.report.warnings, [])


class FormatAndOptionTests(SignatureTestCase):
    def test_file_formats_and_folder_scan(self):
        self.write("sigdir/ADAPTTest_list.yml", VALID.format(sid="T-FMT-LIST", sev=2))
        self.write("sigdir/ADAPTTest_single.yaml", """
            id: T-FMT-ONE
            name: single mapping file
            severity: 2
            conditions:
              - field: command
                contains: 'ADAPTTest_valid'
            """)
        self.write("sigdir/sub/ADAPTTest_nested.YAML", "signatures:" + VALID.format(sid="T-FMT-NESTED", sev=2))
        self.write("sigdir/.hidden/ADAPTTest_hidden.yaml", "signatures:" + VALID.format(sid="T-FMT-HIDDEN", sev=2))
        self.write("sigdir/ADAPTTest_notes.txt", "signatures:" + VALID.format(sid="T-FMT-TXT", sev=2))
        self.write("sigdir/ADAPTTest_empty.yaml", "")
        found, ctx = self.run_yaml(command_report(), dirs=[self.tmp / "sigdir"])
        self.assertEqual(set(found), {"T-FMT-LIST", "T-FMT-ONE", "T-FMT-NESTED"})
        self.assertEqual(ctx.report.warnings, [])

    def test_options(self):
        self.write("sigdir/ADAPTTest_opts.yaml", "signatures:" + VALID.format(sid="T-OPT-LOW", sev=2)
                   + VALID.format(sid="T-OPT-HIGH", sev=6) + VALID.format(sid="T-OPT-SKIP-1", sev=6))
        extra = self.write("extra/ADAPTTest_extra.yaml", "signatures:" + VALID.format(sid="T-OPT-EXTRA", sev=5))
        self.cfg.set("plugins.yaml_signatures.disabled_ids", ["t-opt-skip-*"])
        self.cfg.set("plugins.yaml_signatures.min_severity", 3)
        self.cfg.set("plugins.yaml_signatures.extra_dirs", [str(extra.parent)])
        found, _ = self.run_yaml(command_report(), dirs=[self.tmp / "sigdir"])
        self.assertEqual(set(found), {"T-OPT-HIGH", "T-OPT-EXTRA"})

    def test_cancelled_analysis(self):
        self.write("sigdir/ADAPTTest_cancel.yaml", "signatures:" + VALID.format(sid="T-CANCEL", sev=2))
        ctx = self.ctx(command_report())
        ctx.cancel.cancel()
        with patch_signature_dirs(self.tmp / "sigdir"):
            self.assertEqual(Y.YamlSignatures(self.cfg).evaluate(ctx), [])

    def test_no_signature_folders(self):
        found, ctx = self.run_yaml(command_report(), dirs=[self.tmp / "ADAPTTest_nothing_here"])
        self.assertEqual(found, {})
        self.assertEqual(ctx.report.warnings, [])


if __name__ == "__main__":
    unittest.main()
