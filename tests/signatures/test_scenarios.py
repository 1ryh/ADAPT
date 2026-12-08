"""End-to-end scenarios for every plugin of this area together with the bundled packs.

* a malicious synthetic run must produce the expected YAML and built-in findings;
* an empty report and a benign PowerShell-harness run must not produce anything with severity >= 5;
* malformed report shapes (as found in old / partial / hand-edited report.json files) must never raise.
"""

from __future__ import annotations

import dataclasses
import json
import re
import sys
import unittest
from pathlib import Path

if str(Path(__file__).resolve().parents[2]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from adapt.core.models import IOC, Connection, DnsRecord, FileEvent, ProcessInfo, RegistryEvent  # noqa: E402
from adapt.plugins.signatures import yaml_signatures as Y  # noqa: E402
from tests.signatures._helpers import (BUILTIN_CLASSES, BUNDLED_DIR, STAGED, STAGING_DIR,  # noqa: E402
                                       SignatureTestCase, add_cmd, add_dns, add_file, add_proc, add_reg, add_root,
                                       by_id, encoded_ps, evaluate, is_mine, make_report, patch_signature_dirs)

TEMP = r"C:\Users\analyst\AppData\Local\Temp"
POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
RUN_KEY = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
TASK_TARGET = r"C:\Users\Public\ADAPTTest_signatures.exe"
CATEGORIES = {"command_and_control", "exfiltration", "collection", "credential_access", "defense_evasion",
              "privilege_escalation", "discovery", "execution", "impact", "persistence"}
MITRE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


def malicious_report():
    rep = make_report(staged=STAGED)
    add_root(rep)
    add_reg(rep, RUN_KEY, "ADAPTTest_signatures", STAGED, pid=4000, process="ADAPTTest_signatures.exe",
            attributed=True)
    add_cmd(rep, f"powershell.exe -NoProfile -enc {encoded_ps()}", pid=4000)
    add_cmd(rep, "vssadmin.exe delete shadows /all /quiet", pid=4000)
    add_cmd(rep, f'schtasks /create /tn ADAPTTest_signatures_Task /tr "{TASK_TARGET}" /sc onlogon', pid=4000)
    add_dns(rep, "adapttest.invalid", rcode="NXDOMAIN", attributed=True, pid=4000)
    rep.add_ioc("mutex", "AsyncMutex_6SI8OkPnk_ADAPTTest_signatures", "dynamic:handles")
    rep.dynamic["api_trace"] = {"summary": {"VirtualAllocEx": 1, "WriteProcessMemory": 1, "CreateRemoteThread": 1}}
    return rep


def benign_harness_report():
    """What a harmless PowerShell script run looks like after correlation (harness, conhost, policy test files)."""
    staged = STAGING_DIR + r"\ADAPTTest_signatures.ps1"
    rep = make_report(name="ADAPTTest_signatures.ps1", staged=staged)
    cmdline = f'"{POWERSHELL}" -NoProfile -ExecutionPolicy Bypass -File "{staged}"'
    rep.dynamic["execution"] = {"command_line": cmdline, "staged_path": staged, "root_pid": 4000,
                                "method": "powershell"}
    add_root(rep, image=POWERSHELL, command_line=cmdline)
    add_cmd(rep, cmdline, pid=4000)
    add_cmd(rep, "Write-Output 'ADAPTTest_signatures'", pid=4000, kind="powershell_scriptblock")
    add_proc(rep, 4004, 4000, r"C:\Windows\System32\conhost.exe",
             r"\??\C:\Windows\system32\conhost.exe 0xffffffff -ForceV1", parent_image=POWERSHELL)
    add_proc(rep, 4008, 4000, r"C:\Windows\System32\whoami.exe", "whoami", parent_image=POWERSHELL)
    add_cmd(rep, "whoami", pid=4008)
    for ext in (".ps1", ".psm1"):
        path = TEMP + r"\__PSScriptPolicyTest_adapttest" + ext
        add_file(rep, path, "created", pid=4000, process="powershell.exe", attributed=True)
        add_file(rep, path, "deleted", pid=4000, process="powershell.exe", attributed=True)
    add_reg(rep, r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs", "MRUListEx", "0x01",
            pid=5000, process="explorer.exe", noise=True)
    zone = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap"
    for value in ("ProxyBypass", "IntranetName", "UNCAsIntranet", "AutoDetect"):
        add_reg(rep, zone, value, "1", pid=4000, process="powershell.exe", attributed=True, data_type="REG_DWORD")
    add_dns(rep, "www.microsoft.com", answers=["192.0.2.80"], pid=4000)
    rep.dynamic["api_trace"] = {"summary": {name: 3 for name in (
        "LoadLibraryExW", "GetProcAddress", "IsDebuggerPresent", "CreateFileW", "RegOpenKeyExW",
        "NtAllocateVirtualMemory", "VirtualProtect", "CreateProcessW", "ResumeThread")}}
    return rep


class ScenarioCase(SignatureTestCase):
    def run_all(self, report, shared=None):
        """Evaluate yaml_signatures (bundled packs only) + every built-in signature; check generic invariants."""
        ctx = self.ctx(report)
        ctx.shared.update(shared or {})
        with patch_signature_dirs(BUNDLED_DIR):
            findings = evaluate(ctx)
        for f in findings:
            self.assertTrue(is_mine(f), f)
            self.assertTrue(1 <= f.severity <= 10, f)
            self.assertTrue(f.id and f.name and f.description and f.category, f)
            self.assertEvidenceSafe(f)
        json.dumps([dataclasses.asdict(f) for f in findings])  # JSON-safe
        self.assertFalse([w for w in ctx.report.warnings if "signature" in w.lower()], ctx.report.warnings)
        return findings


class MaliciousScenarioTest(ScenarioCase):
    def test_expected_findings(self):
        found = by_id(self.run_all(malicious_report()))
        expected = {"ADAPT-PERS-001": 7, "ADAPT-EXEC-001": 6, "ADAPT-IMP-001": 9, "ADAPT-PERS-003": 7,
                    "ADAPT-C2-001": 3, "ADAPT-DEF-012": 8, "SIG-injection_sequence": 8, "SIG-autostart_dropped": 8}
        for fid, severity in expected.items():
            with self.subTest(finding=fid):
                self.assertIn(fid, found, sorted(found))
                self.assertEqual(found[fid].severity, severity, found[fid].evidence)
        self.assertIn("T1547.001", found["ADAPT-PERS-001"].mitre)
        self.assertIn("T1490", found["ADAPT-IMP-001"].mitre)
        self.assertIn("T1053.005", found["SIG-autostart_dropped"].mitre)
        self.assertIn("T1055", found["SIG-injection_sequence"].mitre)
        self.assertTrue(found["ADAPT-PERS-001"].source.startswith("yaml:"))
        self.assertIn("persistence.yaml", found["ADAPT-PERS-001"].source)
        self.assertEqual(found["SIG-injection_sequence"].source, "sig_injection_sequence")
        self.assertTrue(any("vssadmin" in e.lower() for e in found["ADAPT-IMP-001"].evidence))
        self.assertTrue(any("adapttest.invalid" in e for e in found["ADAPT-C2-001"].evidence))
        # the same report evaluated twice gives the same result (no state kept between evaluations)
        again = by_id(self.run_all(malicious_report()))
        self.assertEqual(sorted(found), sorted(again))

    def test_user_dir_can_disable_and_override_bundled_signatures(self):
        user = self.tmp / "user_sigs"
        self.write("user_sigs/ADAPTTest_override.yaml", """
            - id: ADAPT-C2-001
              enabled: false
            - id: ADAPT-IMP-001
              name: ADAPTTest overridden shadow copy rule
              severity: 4
              conditions:
                - field: command
                  contains: vssadmin
        """)
        ctx = self.ctx(malicious_report())
        with patch_signature_dirs(BUNDLED_DIR, user):
            found = by_id(Y.YamlSignatures(self.cfg).evaluate(ctx))
        self.assertNotIn("ADAPT-C2-001", found)
        self.assertEqual(found["ADAPT-IMP-001"].severity, 4)
        self.assertEqual(found["ADAPT-IMP-001"].name, "ADAPTTest overridden shadow copy rule")
        self.assertIn("ADAPTTest_override.yaml", found["ADAPT-IMP-001"].source)
        self.assertIn("ADAPT-PERS-001", found)


class BenignScenarioTest(ScenarioCase):
    def test_empty_report_has_no_findings(self):
        self.assertEqual(self.run_all(make_report()), [])

    def test_empty_report_with_root_only(self):
        rep = make_report(staged=STAGED)
        add_root(rep)
        self.assertEqual(self.run_all(rep), [])

    def test_benign_powershell_harness_run(self):
        findings = self.run_all(benign_harness_report())
        loud = [(f.id, f.severity, f.evidence) for f in findings if f.severity >= 5]
        self.assertEqual(loud, [])
        # the engine did look at the report: whoami is reported, but only as low-severity discovery
        found = by_id(findings)
        self.assertIn("ADAPT-DISC-001", found)
        self.assertLessEqual(found["ADAPT-DISC-001"].severity, 3)
        # the harness command line (-ExecutionPolicy Bypass) is not attributed to the sample
        for f in findings:
            self.assertFalse(any("executionpolicy bypass" in e.lower() for e in f.evidence), (f.id, f.evidence))


class RobustnessTest(ScenarioCase):
    def malformed_report(self):
        rep = make_report(staged=STAGED)
        add_root(rep)
        rep.dynamic["api_trace"] = {
            "summary": {"": 3, None: 1, "VirtualAllocEx": "x", "kernel32.dll!WriteProcessMemory": None,
                        "CreateRemoteThread": float("inf"), "NtUnmapViewOfSection": -5},
            "calls": ["junk", None, {"api": None}, {"api": "CreateProcessW", "args": "0x4"},
                      {"api": "CreateProcessW", "args": [None, {"x": 1}, 4]}, {"name": "connect", "t": "soon"},
                      {"name": "connect", "t": float("nan")}, {"api": "SetThreadContext", "args": {"h": None}},
                      {"api": "WriteProcessMemory", "args": ["-1", None]}, {"function": 42}]}
        rep.dynamic["dropped_files"] = ["junk", None, {"path": None}, {"path": 5, "yara": "x"},
                                        {"path": TEMP + r"\ADAPTTest_signatures_drop.exe", "yara": [None, "x"]}]
        rep.dynamic["execution"] = "not a dict"
        rep.dynamic["memory"] = {"interesting_strings": [None, 5, {"value": "IsDebuggerPresent"}, ["x"], "vmtoolsd"]}
        rep.dynamic["network"] = "x"
        rep.static["strings"] = ["ADAPTTest_signatures", None]
        rep.static["floss"] = "x"
        rep.static["pe"] = {"sections": [None, "x", {"name": None, "entropy": "high", "raw_size": "big"},
                                         {"name": ".text", "entropy": float("inf"), "characteristics": "0xE0000020"}],
                            "imports": "x", "import_count": "many", "packers": None, "entry_section": None}
        rep.static["fileinfo"] = "x"
        rep.static["yara_scan"] = {"matches": [None, {"rule": None}, "x"]}
        rep.add_connection(Connection(protocol="tcp", dst_ip="192.0.2.10", dst_port="https"))
        rep.network.connections.append(Connection(protocol="tcp", dst_ip=None, dst_port=None))
        rep.network.dns.append(DnsRecord(query=None, rcode=None))
        rep.registry.append(RegistryEvent(action="value_set", key=r"HKCU\Software\ADAPTTest_signatures",
                                          value_name=None, data=None))
        rep.registry.append(RegistryEvent(action=None, key=None))
        rep.files.append(FileEvent(action=None, path=None))
        rep.files.append(FileEvent(action="renamed", path=TEMP + r"\ADAPTTest_a.txt", new_path=None))
        rep.processes.append(ProcessInfo(pid=4100, ppid=4000, name=None, image=None, command_line=None, in_tree=True))
        rep.iocs.append(IOC(type="mutex", value=None))
        add_cmd(rep, "", pid=4000)
        rep.commands[-1].decoded = None
        return rep

    def test_malformed_shapes_do_not_raise(self):
        for cls in BUILTIN_CLASSES + [Y.YamlSignatures]:
            with self.subTest(plugin=cls.name):
                ctx = self.ctx(self.malformed_report())
                with patch_signature_dirs(BUNDLED_DIR):
                    findings = cls(self.cfg).evaluate(ctx)
                for f in findings:
                    self.assertEvidenceSafe(f)
                json.dumps([dataclasses.asdict(f) for f in findings])

    def test_non_dict_sections(self):
        rep = make_report()
        rep.dynamic = {"api_trace": "x", "execution": None, "memory": "x", "dropped_files": "x"}
        rep.static = {"pe": "x", "strings": "x", "yara_scan": "x", "floss": None}
        self.run_all(rep)


class MetadataTest(unittest.TestCase):
    def test_builtin_metadata(self):
        names = [c.name for c in BUILTIN_CLASSES]
        self.assertGreaterEqual(len(names), 11)
        self.assertEqual(len(names), len(set(names)))
        for cls in BUILTIN_CLASSES:
            with self.subTest(plugin=cls.name):
                self.assertTrue(cls.name.startswith("sig_"))
                self.assertTrue(cls.title and cls.description)
                self.assertTrue(1 <= cls.severity <= 10)
                self.assertIn(cls.signature_category, CATEGORIES)
                self.assertTrue(cls.mitre)
                for tid in cls.mitre:
                    self.assertRegex(tid, MITRE_RE)

    def test_option_defaults_within_bounds(self):
        for cls in BUILTIN_CLASSES + [Y.YamlSignatures]:
            for opt in getattr(cls, "options", None) or []:
                with self.subTest(plugin=cls.name, option=opt.key):
                    if opt.minimum is not None:
                        self.assertGreaterEqual(opt.default, opt.minimum)
                    if opt.maximum is not None:
                        self.assertLessEqual(opt.default, opt.maximum)


if __name__ == "__main__":
    unittest.main()
