"""YAML engine semantics (docs/PLUGIN_DEVELOPMENT.md section 5) on synthetic reports.

Covers every operator, ``exclude`` (incl. sibling fields), ``action``, ``min_count`` (condition and
signature level), ``match: any|all``, ``include_noise``, the harness command line and evidence limits.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

if str(Path(__file__).resolve().parents[2]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tests.signatures._helpers import (STAGED, STAGING_DIR, SignatureTestCase, add_cmd, add_dns,  # noqa: E402
                                       add_file, add_proc, add_reg, add_root, make_report)

ECHO = "cmd.exe /c echo ADAPTTest_signatures"

OPERATORS_YAML = r"""
signatures:
  - id: T-EQ
    name: equals the full value, case-insensitive
    severity: 3
    conditions:
      - field: command
        equals: 'CMD.EXE /C ECHO adapttest_SIGNATURES'
  - id: T-EQ-NO
    name: equals never matches a part of the value
    severity: 3
    conditions:
      - field: command
        equals: 'cmd.exe /c echo'
  - id: T-CONTAINS
    name: contains
    severity: 3
    conditions:
      - field: command
        contains: 'ECHO adapttest'
  - id: T-CONTAINS-NO
    name: contains (absent)
    severity: 3
    conditions:
      - field: command
        contains: 'ADAPTTest_other'
  - id: T-START
    name: startswith
    severity: 3
    conditions:
      - field: command
        startswith: 'CMD.exe /c'
  - id: T-START-NO
    name: startswith (only in the middle)
    severity: 3
    conditions:
      - field: command
        startswith: 'echo'
  - id: T-END
    name: endswith
    severity: 3
    conditions:
      - field: command
        endswith: '_SIGNATURES'
  - id: T-END-NO
    name: endswith (only at the start)
    severity: 3
    conditions:
      - field: command
        endswith: 'cmd.exe'
  - id: T-REGEX
    name: regex, case-insensitive
    severity: 3
    conditions:
      - field: command
        regex: '^CMD\.exe\s+/C\s+ECHO\s+adapttest_\w+$'
  - id: T-REGEX-NO
    name: regex (absent)
    severity: 3
    conditions:
      - field: command
        regex: '\bpowershell\b'
  - id: T-LIST
    name: a list means any of
    severity: 3
    conditions:
      - field: command
        contains: ['ADAPTTest_nothing', 'echo ADAPTTest']
  - id: T-LIST-EQ
    name: equals with a list
    severity: 3
    conditions:
      - field: command
        equals: ['whoami', 'cmd.exe /c echo adapttest_signatures']
  - id: T-LIST-NO
    name: no list value matches
    severity: 3
    conditions:
      - field: command
        contains: ['ADAPTTest_nothing', 'ADAPTTest_neither']
        regex: ['^x', '^y']
  - id: T-AND
    name: all operators must match the same value
    severity: 3
    conditions:
      - field: command
        startswith: 'cmd.exe'
        contains: 'echo'
        regex: 'signatures$'
  - id: T-AND-NO
    name: one operator fails
    severity: 3
    conditions:
      - field: command
        startswith: 'cmd.exe'
        contains: 'powershell'
"""

EXCLUDE_YAML = r"""
signatures:
  - id: T-EXCL-MAP
    name: exclude mapping
    severity: 3
    conditions:
      - field: command
        contains: 'ADAPTTest_excl'
        exclude:
          contains: 'benign'
  - id: T-EXCL-LIST
    name: exclude list with a regex
    severity: 3
    conditions:
      - field: command
        contains: 'ADAPTTest_excl'
        exclude:
          - contains: 'benign'
          - regex: 'ADAPTTest_excl_b\d$'
  - id: T-EXCL-ALL
    name: every value excluded
    severity: 3
    conditions:
      - field: command
        contains: 'ADAPTTest_excl'
        exclude:
          startswith: 'cmd.exe /c echo ADAPTTest_excl'
  - id: T-EXCL-SIBLING
    name: exclude on another attribute of the same registry event
    severity: 3
    conditions:
      - field: registry.key
        endswith: '\CurrentVersion\Run'
        exclude:
          field: registry.data
          contains: ['OneDrive.exe', 'Teams.exe']
  - id: T-EXCL-PROC-SIBLING
    name: exclude on the command line of the same process
    severity: 3
    conditions:
      - field: process.image
        endswith: '\cmd.exe'
        exclude:
          field: process.command_line
          contains: 'ADAPTTest_excl_benign'
"""

ACTION_YAML = r"""
signatures:
  - id: T-ACT-SET
    name: registry value_set only
    severity: 3
    conditions:
      - field: registry.key
        contains: 'ADAPTTest_signatures'
        action: value_set
  - id: T-ACT-KEY
    name: registry key_created (list form)
    severity: 3
    conditions:
      - field: registry.key
        contains: 'ADAPTTest_signatures'
        action: [key_created]
  - id: T-ACT-REG-NO
    name: registry key_deleted (absent)
    severity: 3
    conditions:
      - field: registry.key
        contains: 'ADAPTTest_signatures'
        action: [key_deleted, value_deleted]
  - id: T-FILE-CREATED
    name: file created
    severity: 3
    conditions:
      - field: file.path
        contains: 'ADAPTTest_signatures'
        action: created
  - id: T-FILE-DELETED
    name: file deleted (created+deleted counts)
    severity: 3
    conditions:
      - field: file.path
        contains: 'ADAPTTest_signatures'
        action: Deleted
  - id: T-FILE-MODIFIED
    name: file modified
    severity: 3
    conditions:
      - field: file.path
        contains: 'ADAPTTest_signatures'
        action: modified
  - id: T-FILE-NO
    name: file renamed (absent)
    severity: 3
    conditions:
      - field: file.path
        contains: 'ADAPTTest_signatures'
        action: renamed
"""

COUNT_MATCH_YAML = r"""
signatures:
  - id: T-MIN-3
    name: three distinct values
    severity: 3
    conditions:
      - field: command
        regex: '^(whoami|ipconfig|systeminfo)\b'
        min_count: 3
  - id: T-MIN-4
    name: four distinct values (duplicates count once)
    severity: 3
    conditions:
      - field: command
        regex: '^(whoami|ipconfig|systeminfo)\b'
        min_count: 4
  - id: T-SIGMIN-2
    name: signature-level min_count over two conditions
    severity: 3
    min_count: 2
    conditions:
      - field: command
        equals: whoami
      - field: command
        startswith: ipconfig
  - id: T-SIGMIN-3
    name: signature-level min_count not reached
    severity: 3
    min_count: 3
    conditions:
      - field: command
        equals: whoami
      - field: command
        startswith: ipconfig
  - id: T-ALL
    name: match all, every condition present
    severity: 3
    match: all
    conditions:
      - field: command
        equals: whoami
      - field: network.domain
        endswith: '.invalid'
  - id: T-ALL-NO
    name: match all, one condition missing
    severity: 3
    match: all
    conditions:
      - field: command
        equals: whoami
      - field: network.domain
        endswith: '.example'
  - id: T-ANY
    name: match any (default)
    severity: 3
    conditions:
      - field: command
        equals: 'ADAPTTest_not_present'
      - field: network.domain
        endswith: '.invalid'
  - id: T-ALL-MIN-NO
    name: match all with a condition below its min_count
    severity: 3
    match: all
    conditions:
      - field: command
        equals: whoami
      - field: network.domain
        endswith: '.invalid'
        min_count: 2
"""

NOISE_CONDITIONS = r"""
      - field: process.command_line
        contains: 'ADAPTTest_signatures_noise'
      - field: registry.key
        contains: 'ADAPTTest_signatures\Noise'
      - field: network.domain
        equals: ['noise.adapttest.invalid', 'www.microsoft.com']
      - field: process.image
        endswith: '\msedge.exe'
      - field: command
        contains: 'ADAPTTest_signatures_noise'
"""

NOISE_YAML = r"""
signatures:
  - id: T-NOISE-OFF
    name: noise is ignored by default
    severity: 3
    conditions:""" + NOISE_CONDITIONS + r"""
  - id: T-NOISE-SIG
    name: signature-level include_noise
    severity: 3
    include_noise: true
    conditions:""" + NOISE_CONDITIONS + r"""
  - id: T-NOISE-COND
    name: condition-level include_noise
    severity: 3
    conditions:
      - field: network.domain
        equals: ['noise.adapttest.invalid', 'www.microsoft.com']
        include_noise: true
      - field: process.command_line
        contains: 'ADAPTTest_signatures_noise'
  - id: T-NOISE-OVERRIDE
    name: condition-level false wins over the signature level
    severity: 3
    include_noise: true
    conditions:
      - field: network.domain
        equals: ['noise.adapttest.invalid', 'www.microsoft.com']
        include_noise: false
"""

HARNESS_YAML = r"""
signatures:
  - id: T-HARNESS
    name: harness command line is noise
    severity: 3
    conditions:
      - field: process.command_line
        contains: '-ExecutionPolicy Bypass'
      - field: command
        contains: '-ExecutionPolicy Bypass'
  - id: T-HARNESS-NOISE
    name: harness command line with include_noise
    severity: 3
    include_noise: true
    conditions:
      - field: process.command_line
        contains: '-ExecutionPolicy Bypass'
      - field: command
        contains: '-ExecutionPolicy Bypass'
  - id: T-HARNESS-IMAGE
    name: the root image itself is not noise
    severity: 3
    conditions:
      - field: process.image
        endswith: '\powershell.exe'
"""

EVIDENCE_YAML = r"""
signatures:
  - id: T-EVIDENCE
    name: ADAPTTest evidence limits
    description: Evidence is capped at 10 distinct values of at most 200 characters.
    severity: 4
    category: execution
    mitre: [t1059.003, T1059.003, TA0002]
    conditions:
      - field: command
        contains: 'ADAPTTest_evidence'
  - id: T-TAIL
    name: snippet around a late match
    severity: 2
    conditions:
      - field: command
        contains: 'ADAPTTest_tail_marker'
"""


class OperatorTests(SignatureTestCase):
    def test_operators(self):
        rep = make_report()
        add_cmd(rep, ECHO)
        found, ctx = self.run_yaml(rep, OPERATORS_YAML)
        fired = {"T-EQ", "T-CONTAINS", "T-START", "T-END", "T-REGEX", "T-LIST", "T-LIST-EQ", "T-AND"}
        self.assertEqual(set(found), fired)
        for sid in fired:
            self.assertEqual(found[sid].evidence, [ECHO], sid)
            self.assertEqual(found[sid].source, "yaml:ADAPTTest_sigs.yaml")
            self.assertEqual(found[sid].severity, 3)
        self.assertEqual(ctx.report.warnings, [])


class ExcludeTests(SignatureTestCase):
    def test_exclude_forms(self):
        rep = make_report()
        add_root(rep)
        for suffix in ("a1", "b2", "benign"):
            add_cmd(rep, f"cmd.exe /c echo ADAPTTest_excl_{suffix}")
        run_key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
        add_reg(rep, run_key, "OneDrive", r'"C:\Users\analyst\AppData\Local\Microsoft\OneDrive\OneDrive.exe" /background')
        add_reg(rep, run_key, "ADAPTTest_signatures", STAGED, pid=4000, attributed=True)
        add_proc(rep, 4100, 4000, r"C:\Windows\System32\cmd.exe", "cmd.exe /c echo ADAPTTest_excl_benign")
        add_proc(rep, 4200, 4000, r"C:\Windows\SysWOW64\cmd.exe", "cmd.exe /c echo ADAPTTest_excl_a1")
        found, _ = self.run_yaml(rep, EXCLUDE_YAML)
        self.assertEqual(sorted(found["T-EXCL-MAP"].evidence),
                         ["cmd.exe /c echo ADAPTTest_excl_a1", "cmd.exe /c echo ADAPTTest_excl_b2"])
        self.assertEqual(found["T-EXCL-LIST"].evidence, ["cmd.exe /c echo ADAPTTest_excl_a1"])
        self.assertNotIn("T-EXCL-ALL", found)
        self.assertEqual(found["T-EXCL-SIBLING"].evidence, [rf"{run_key}\ADAPTTest_signatures = {STAGED}"])
        self.assertEqual(found["T-EXCL-PROC-SIBLING"].evidence, [r"C:\Windows\SysWOW64\cmd.exe"])


class ActionTests(SignatureTestCase):
    def test_registry_and_file_actions(self):
        rep = make_report()
        add_reg(rep, r"HKCU\Software\ADAPTTest_signatures\Config", "Mode", "1")
        add_reg(rep, r"HKCU\Software\ADAPTTest_signatures\Created", action="key_created")
        temp = r"C:\Users\analyst\AppData\Local\Temp"
        add_file(rep, temp + r"\ADAPTTest_signatures_a.txt")
        add_file(rep, temp + r"\ADAPTTest_signatures_b.txt")
        add_file(rep, temp + r"\ADAPTTest_signatures_b.txt", action="deleted")  # -> created+deleted
        add_file(rep, temp + r"\ADAPTTest_signatures_c.txt", action="modified")
        found, ctx = self.run_yaml(rep, ACTION_YAML)
        self.assertEqual(found["T-ACT-SET"].evidence, [r"HKCU\Software\ADAPTTest_signatures\Config\Mode = 1"])
        self.assertEqual(found["T-ACT-KEY"].evidence, [r"HKCU\Software\ADAPTTest_signatures\Created"])
        self.assertNotIn("T-ACT-REG-NO", found)
        self.assertEqual(sorted(found["T-FILE-CREATED"].evidence),
                         [temp + r"\ADAPTTest_signatures_a.txt", temp + r"\ADAPTTest_signatures_b.txt"])
        self.assertEqual(found["T-FILE-DELETED"].evidence, [temp + r"\ADAPTTest_signatures_b.txt"])
        self.assertEqual(found["T-FILE-MODIFIED"].evidence, [temp + r"\ADAPTTest_signatures_c.txt"])
        self.assertNotIn("T-FILE-NO", found)
        self.assertEqual(ctx.report.warnings, [])


class CountAndMatchTests(SignatureTestCase):
    def report(self, *commands):
        rep = make_report()
        for command in commands:
            add_cmd(rep, command)
        add_cmd(rep, "whoami", kind="powershell_scriptblock")  # same value from another source
        add_dns(rep, "adapttest.invalid", rcode="NXDOMAIN")
        return rep

    def test_min_count_and_match(self):
        found, _ = self.run_yaml(self.report("whoami", "ipconfig /all", "systeminfo"), COUNT_MATCH_YAML)
        self.assertEqual(sorted(found["T-MIN-3"].evidence), ["ipconfig /all", "systeminfo", "whoami"])
        self.assertNotIn("T-MIN-4", found)
        self.assertEqual(sorted(found["T-SIGMIN-2"].evidence), ["ipconfig /all", "whoami"])
        self.assertNotIn("T-SIGMIN-3", found)
        self.assertEqual(sorted(found["T-ALL"].evidence), ["adapttest.invalid", "whoami"])
        self.assertNotIn("T-ALL-NO", found)
        self.assertEqual(found["T-ANY"].evidence, ["adapttest.invalid"])
        self.assertNotIn("T-ALL-MIN-NO", found)

    def test_min_count_not_reached(self):
        found, _ = self.run_yaml(self.report("whoami", "ipconfig /all"), COUNT_MATCH_YAML)
        self.assertNotIn("T-MIN-3", found)
        self.assertIn("T-SIGMIN-2", found)

    def test_signature_level_min_count_one_condition(self):
        found, _ = self.run_yaml(self.report("whoami"), COUNT_MATCH_YAML)
        self.assertNotIn("T-SIGMIN-2", found)  # one distinct value only
        self.assertIn("T-ALL", found)


class NoiseTests(SignatureTestCase):
    def noisy_report(self):
        rep = make_report()
        add_root(rep)
        add_proc(rep, 7000, 600, r"C:\Windows\System32\svchost.exe",
                 r"C:\Windows\System32\svchost.exe -k ADAPTTest_signatures_noise", in_tree=False)
        add_proc(rep, 4100, 4000, r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                 "msedge.exe --ADAPTTest_signatures")  # in the tree but whitelisted
        add_cmd(rep, r"C:\Windows\System32\svchost.exe -k ADAPTTest_signatures_noise", pid=7000)
        add_reg(rep, r"HKCU\Software\ADAPTTest_signatures\Noise", "Value", "1", noise=True)
        add_dns(rep, "noise.adapttest.invalid", noise=True)
        add_dns(rep, "www.microsoft.com")  # whitelisted domain
        return rep

    def test_include_noise_levels(self):
        found, _ = self.run_yaml(self.noisy_report(), NOISE_YAML)
        self.assertNotIn("T-NOISE-OFF", found)
        self.assertNotIn("T-NOISE-OVERRIDE", found)
        self.assertEqual(sorted(found["T-NOISE-COND"].evidence), ["noise.adapttest.invalid", "www.microsoft.com"])
        evidence = found["T-NOISE-SIG"].evidence
        for expected in (r"C:\Windows\System32\svchost.exe -k ADAPTTest_signatures_noise",
                         r"HKCU\Software\ADAPTTest_signatures\Noise\Value = 1", "noise.adapttest.invalid",
                         "www.microsoft.com", r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"):
            self.assertIn(expected, evidence)

    def test_non_noise_data_still_matches(self):
        rep = self.noisy_report()
        add_proc(rep, 4300, 4000, r"C:\Windows\System32\cmd.exe", "cmd.exe /c echo ADAPTTest_signatures_noise")
        found, _ = self.run_yaml(rep, NOISE_YAML)
        self.assertEqual(found["T-NOISE-OFF"].evidence, ["cmd.exe /c echo ADAPTTest_signatures_noise"])

    def test_harness_command_line(self):
        staged = STAGING_DIR + r"\ADAPTTest_signatures.ps1"
        cmdline = (r'"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile '
                   rf'-ExecutionPolicy Bypass -File "{staged}"')
        rep = make_report("ADAPTTest_signatures.ps1", staged=staged)
        rep.dynamic["execution"] = {"command_line": cmdline, "staged_path": staged}
        add_root(rep, image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", command_line=cmdline)
        add_cmd(rep, cmdline, pid=4000)
        found, _ = self.run_yaml(rep, HARNESS_YAML)
        self.assertNotIn("T-HARNESS", found)
        self.assertIn("T-HARNESS-NOISE", found)
        self.assertIn("T-HARNESS-IMAGE", found)
        # a different command line from the sample's tree is not the harness
        child = "powershell.exe -ExecutionPolicy Bypass -Command Write-Output ADAPTTest_signatures"
        add_proc(rep, 4100, 4000, r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", child)
        found, _ = self.run_yaml(rep, HARNESS_YAML)
        self.assertEqual(found["T-HARNESS"].evidence, [child])


class EvidenceTests(SignatureTestCase):
    def test_evidence_limits_and_metadata(self):
        rep = make_report()
        for i in range(15):
            add_cmd(rep, f"cmd.exe /c echo ADAPTTest_evidence_{i:02d} " + "x" * 480)
        add_cmd(rep, "cmd.exe /c echo " + "y" * 400 + " ADAPTTest_tail_marker " + "z" * 100)
        found, _ = self.run_yaml(rep, EVIDENCE_YAML)
        f = found["T-EVIDENCE"]
        self.assertEvidenceSafe(f)
        self.assertEqual(len(f.evidence), 10)
        self.assertEqual(len(set(f.evidence)), 10)
        self.assertEqual(f.name, "ADAPTTest evidence limits")
        self.assertTrue(f.description.startswith("Evidence is capped"))
        self.assertEqual((f.severity, f.category, f.mitre), (4, "execution", ["T1059.003", "TA0002"]))
        self.assertEqual(f.source, "yaml:ADAPTTest_sigs.yaml")
        tail = found["T-TAIL"]
        self.assertEvidenceSafe(tail)
        self.assertIn("ADAPTTest_tail_marker", tail.evidence[0])
        self.assertEqual(tail.description, "snippet around a late match")  # defaults to the name

    def test_max_evidence_option(self):
        self.cfg.set("plugins.yaml_signatures.max_evidence", 3)
        rep = make_report()
        for i in range(6):
            add_cmd(rep, f"cmd.exe /c echo ADAPTTest_evidence_{i}")
        found, _ = self.run_yaml(rep, EVIDENCE_YAML)
        self.assertEqual(len(found["T-EVIDENCE"].evidence), 3)


if __name__ == "__main__":
    unittest.main()
