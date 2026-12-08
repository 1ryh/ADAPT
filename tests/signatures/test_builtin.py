"""Built-in (code) signatures: a positive case per behaviour plus calibration / benign counter-cases.

Everything runs on synthetic in-memory reports; the only file written is a tiny pcap in the temp dir.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import sys
import unittest
from pathlib import Path

if str(Path(__file__).resolve().parents[2]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from adapt.core.models import Connection  # noqa: E402
from adapt.plugins.signatures import builtin_signatures as B  # noqa: E402
from tests.signatures._helpers import (STAGED, STAGING_DIR, SignatureTestCase, add_cmd, add_dns,  # noqa: E402
                                       add_file, add_proc, add_reg, add_root, evaluate, make_report)

TEMP = r"C:\Users\analyst\AppData\Local\Temp"
ROAMING = r"C:\Users\analyst\AppData\Roaming"
DOCS = r"C:\Users\analyst\Documents"
POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
CMD = r"C:\Windows\System32\cmd.exe"
RUN_KEY = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
SYSTEM32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")


def system_sha256(name: str) -> str:
    path = os.path.join(SYSTEM32, name)
    if not os.path.isfile(path):
        return ""
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def base_report(name: str = "ADAPTTest_signatures.exe", staged: str = STAGED):
    rep = make_report(name=name, staged=staged)
    add_root(rep, image=staged or STAGED)
    return rep


def api_report(summary=None, calls=None):
    rep = base_report()
    trace = {}
    if summary is not None:
        trace["summary"] = summary
    if calls is not None:
        trace["calls"] = calls
    rep.dynamic["api_trace"] = trace
    return rep


class BuiltinCase(SignatureTestCase):
    cls = None

    def run_sig(self, report, cls=None):
        cls = cls or self.cls
        findings = evaluate(self.ctx(report), [cls])
        self.assertLessEqual(len(findings), 1, findings)
        for f in findings:
            self.assertEqual(f.id, "SIG-" + cls.name[4:])
            self.assertEqual(f.source, cls.name)
            self.assertTrue(f.mitre and f.category and f.name and f.description)
            self.assertTrue(1 <= f.severity <= 10)
            self.assertTrue(f.evidence)
            self.assertEvidenceSafe(f)
        return findings[0] if findings else None

    def expect(self, report, severity, cls=None):
        f = self.run_sig(report, cls)
        if severity is None:
            self.assertIsNone(f, f and f.evidence)
        else:
            self.assertIsNotNone(f, f"{(cls or self.cls).name} did not fire")
            self.assertEqual(f.severity, severity, f.evidence)
        return f


class InjectionTests(BuiltinCase):
    cls = B.InjectionSequence

    def test_classic_sequence(self):
        f = self.expect(api_report({"kernel32.dll!VirtualAllocEx": 1, "WriteProcessMemory": 2,
                                    "CreateRemoteThread": 1}), 8)
        self.assertIn("T1055", f.mitre)
        self.assertIn("WriteProcessMemory (2 call(s))", f.evidence)

    def test_apc_without_allocation(self):
        self.expect(api_report({"WriteProcessMemory": 1, "QueueUserAPC": 1}), 6)

    def test_self_targeting_calls_are_ignored(self):
        names = ("VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread")
        calls = [{"api": n, "args": {"hProcess": "0xffffffff"}} for n in names]
        self.expect(api_report({n: 1 for n in names}, calls), None)

    def test_native_apis_need_a_remote_handle(self):
        summary = {"NtAllocateVirtualMemory": 40, "NtWriteVirtualMemory": 3, "NtCreateThreadEx": 2}
        self.expect(api_report(summary), None)
        calls = [{"api": n, "args": {"ProcessHandle": "0x1a4"}} for n in summary]
        self.expect(api_report(summary, calls), 8)

    def test_nothing_without_trace(self):
        self.expect(base_report(), None)
        self.expect(api_report({"WriteProcessMemory": 1}), None)


class HollowingTests(BuiltinCase):
    cls = B.ProcessHollowing
    SUMMARY = {"CreateProcessW": 1, "NtUnmapViewOfSection": 1, "WriteProcessMemory": 3, "SetThreadContext": 1,
               "ResumeThread": 1}

    def test_hollowing_sequence(self):
        f = self.expect(api_report(dict(self.SUMMARY)), 8)
        self.assertIn("T1055.012", f.mitre)

    def test_suspended_creation(self):
        calls = [{"api": "kernel32.dll!CreateProcessW", "args": {"dwCreationFlags": "0x4"}}]
        f = self.expect(api_report(dict(self.SUMMARY), calls), 9)
        self.assertEqual(f.evidence[0], "process created with CREATE_SUSPENDED")

    def test_weak_combinations_stay_low(self):
        self.expect(api_report({"CreateProcessW": 1, "NtUnmapViewOfSection": 1, "SetThreadContext": 1,
                                "ResumeThread": 1}), 4)
        self.expect(api_report({k: v for k, v in self.SUMMARY.items() if k != "ResumeThread"}), None)
        self.expect(api_report({"CreateProcessW": 5, "ResumeThread": 5}), None)


class SelfDeleteTests(BuiltinCase):
    cls = B.SelfDelete

    def test_delayed_delete_command(self):
        rep = base_report()
        add_cmd(rep, f'cmd.exe /c ping 127.0.0.1 -n 3 > nul & del /f /q "{STAGED}"', pid=4000)
        f = self.expect(rep, 7)
        self.assertIn("T1070.004", f.mitre)

    def test_batch_self_reference(self):
        rep = base_report()
        add_cmd(rep, 'del "%~f0"', pid=4000, kind="script_static")
        self.expect(rep, 6)

    def test_staged_file_deleted(self):
        rep = base_report()
        add_file(rep, STAGED, action="deleted", pid=4000, process="ADAPTTest_signatures.exe")
        self.expect(rep, 7)
        rep = make_report(staged=STAGED)  # deleted by something outside the process tree
        add_file(rep, STAGED, action="deleted", pid=7777, process="ADAPTTest_signatures_other.exe")
        self.expect(rep, 5)
        rep = make_report(staged=STAGED)  # Defender (whitelisted process) quarantining the sample
        add_file(rep, STAGED, action="deleted", pid=7778, process="MsMpEng.exe")
        self.expect(rep, None)

    def test_unrelated_delete(self):
        rep = base_report()
        add_cmd(rep, rf"cmd.exe /c del {TEMP}\ADAPTTest_signatures_tmp.txt", pid=4000)
        add_file(rep, TEMP + r"\ADAPTTest_signatures_tmp.txt", action="deleted", pid=4000)
        self.expect(rep, None)


class DroppedExecutedTests(BuiltinCase):
    cls = B.DroppedExecuted

    def test_dropped_exe_started(self):
        rep = base_report()
        drop = TEMP + r"\ADAPTTest_signatures_drop.exe"
        add_file(rep, drop, pid=4000, attributed=True)
        add_proc(rep, 4100, 4000, drop, f'"{drop}" /quiet')
        f = self.expect(rep, 6)
        self.assertIn("T1105", f.mitre)
        self.assertIn(f"{drop} (started as a process)", f.evidence)

    def test_script_run_through_interpreter(self):
        rep = base_report()
        drop = TEMP + r"\ADAPTTest_signatures_drop.cmd"
        add_file(rep, drop, pid=4000)
        add_proc(rep, 4100, 4000, CMD, f'C:\\Windows\\system32\\cmd.exe /c "{drop}"')
        f = self.expect(rep, 6)
        self.assertIn(f"{drop} (run through a process command line)", f.evidence)

    def test_sensitive_location(self):
        rep = base_report()
        drop = ROAMING + r"\ADAPTTest_signatures\updater.exe"
        add_file(rep, drop, pid=4000)
        add_proc(rep, 4100, 4000, drop)
        self.expect(rep, 7)

    def test_drop_run_delete(self):
        rep = base_report()
        drop = TEMP + r"\ADAPTTest_signatures_stage2.exe"
        add_file(rep, drop, pid=4000)
        add_proc(rep, 4100, 4000, drop)
        add_file(rep, drop, action="deleted", pid=4000)
        f = self.expect(rep, 6)
        self.assertIn(f"{drop} (started as a process, deleted afterwards)", f.evidence)

    def test_copied_or_temporary_files_are_not_executions(self):
        rep = base_report()
        drop = TEMP + r"\ADAPTTest_signatures_copy.exe"
        add_file(rep, drop, pid=4000)
        add_proc(rep, 4100, 4000, CMD, rf'cmd.exe /c copy /y "{drop}" "{DOCS}\ADAPTTest_signatures_backup.bin"')
        other = TEMP + r"\ADAPTTest_signatures_tmp.exe"
        add_file(rep, other, pid=4000)
        add_file(rep, other, action="deleted", pid=4000)
        add_file(rep, TEMP + r"\ADAPTTest_signatures_noise.exe", pid=4000, noise=True)
        add_proc(rep, 4200, 4000, TEMP + r"\ADAPTTest_signatures_noise.exe")
        self.expect(rep, None)


class PackedTests(BuiltinCase):
    cls = B.Packed

    def test_upx(self):
        rep = base_report()
        rep.static["pe"] = {
            "sections": [
                {"name": "UPX0", "entropy": 0.0, "raw_size": 0, "virtual_size": 0x10000,
                 "characteristics": 0xE0000080, "flags": ["EXECUTE", "READ", "WRITE"]},
                {"name": "UPX1", "entropy": 7.91, "raw_size": 0x6000, "virtual_size": 0x6000,
                 "characteristics": 0xE0000040, "flags": ["EXECUTE", "READ", "WRITE"]},
                {"name": ".rsrc", "entropy": 4.2, "raw_size": 0x1000, "virtual_size": 0x1000,
                 "characteristics": 0xC0000040}],
            "packers": ["UPX"], "import_count": 6, "entry_section": "UPX1"}
        f = self.expect(rep, 6)
        self.assertIn("packer: UPX", f.evidence)
        self.assertIn("high-entropy section UPX1 (7.91)", f.evidence)
        self.assertIn("T1027.002", f.mitre)

    def test_two_indicators_stay_below_five(self):
        rep = base_report()
        rep.static["pe"] = {"sections": [{"name": ".text", "entropy": 7.6, "raw_size": 0x8000,
                                          "characteristics": 0x60000020}],
                            "imports": {"KERNEL32.dll": ["LoadLibraryA", "GetProcAddress", "ExitProcess"]}}
        self.expect(rep, 4)
        rep.static["fileinfo"] = {"entropy": 7.5}
        self.expect(rep, 5)

    def test_normal_and_dotnet_binaries(self):
        rep = base_report()
        rep.static["pe"] = {"sections": [
            {"name": ".text", "entropy": 6.2, "raw_size": 0x10000, "characteristics": 0x60000020},
            {"name": ".rdata", "entropy": 4.8, "raw_size": 0x6000, "characteristics": 0x40000040},
            {"name": ".data", "entropy": 1.2, "raw_size": 0x200, "characteristics": 0xC0000040},
            {"name": ".rsrc", "entropy": 3.9, "raw_size": 0x1000, "characteristics": 0x40000040}],
            "import_count": 127, "entry_section": ".text"}
        self.expect(rep, None)
        rep.static["pe"] = {"is_dotnet": True, "import_count": 1, "entry_section": ".text",
                            "sections": [{"name": ".text", "entropy": 6.0, "raw_size": 0x4000,
                                          "characteristics": 0x60000020}]}
        self.expect(rep, None)
        rep.static["pe"] = "not a dict"
        self.expect(rep, None)


class MasqueradingTests(BuiltinCase):
    cls = B.Masquerading

    def test_system_name_in_wrong_folder(self):
        rep = base_report()
        add_proc(rep, 4100, 4000, r"C:\Users\Public\ADAPTTest_signatures\svchost.exe")
        f = self.expect(rep, 7)
        self.assertIn("T1036.005", f.mitre)

    def test_look_alike_name(self):
        rep = base_report()
        add_proc(rep, 4100, 4000, TEMP + r"\ADAPTTest_signatures\scvhost.exe")
        self.expect(rep, 6)

    def test_double_extension_and_rtlo(self):
        self.assertIn("T1036.007", self.expect(make_report(name="ADAPTTest_signatures.pdf.exe"), 6).mitre)
        self.expect(make_report(name="ADAPTTest_signatures.pdf      .exe"), 7)
        f = self.expect(make_report(name="ADAPTTest_signatures\u202etxt.exe"), 7)
        self.assertIn("T1036.002", f.mitre)
        self.assertNotIn("\u202e", "".join(f.evidence))  # escaped, so the evidence text is not reversed
        json.dumps(f.evidence)

    def test_real_system_binaries(self):
        whoami_sha, svchost_sha = system_sha256("whoami.exe"), system_sha256("svchost.exe")
        if not whoami_sha or not svchost_sha:
            self.skipTest("System32 binaries not readable")
        rep = make_report(name="whoami.exe")
        rep.sample.sha256 = whoami_sha
        self.expect(rep, None)
        rep = make_report(name="svchost.exe")
        rep.sample.sha256 = svchost_sha.upper()
        self.expect(rep, None)
        staged = STAGING_DIR + r"\svchost.exe"
        rep = base_report(name="svchost.exe", staged=staged)
        rep.sample.sha256 = "0" * 64
        self.expect(rep, 5)
        rep = base_report()  # an unmodified copy running from a user folder: informational only
        add_proc(rep, 4100, 4000, r"C:\Users\Public\ADAPTTest_signatures\whoami.exe", sha256=whoami_sha)
        self.expect(rep, 4)

    def test_system_folder_is_fine(self):
        rep = base_report()
        add_proc(rep, 4100, 4000, r"C:\Windows\System32\svchost.exe")
        add_proc(rep, 4101, 4000, r"\??\C:\Windows\system32\conhost.exe")
        add_proc(rep, 4102, 4000, POWERSHELL)
        self.expect(rep, None)


class MassFileModificationTests(BuiltinCase):
    cls = B.MassFileModification

    @staticmethod
    def ransom(n=12, note=True, attributed=True):
        rep = base_report()
        for i in range(n):
            add_file(rep, rf"{DOCS}\ADAPTTest_doc_{i}.docx", action="renamed",
                     new_path=rf"{DOCS}\ADAPTTest_doc_{i}.docx.ADAPTTestlocked",
                     pid=4000 if attributed else 0, attributed=attributed)
        if note:
            add_file(rep, rf"{DOCS}\HOW_TO_DECRYPT_ADAPTTest.txt", pid=4000, attributed=True)
        return rep

    def test_renames_with_note(self):
        f = self.expect(self.ransom(), 9)
        self.assertIn("T1486", f.mitre)
        self.assertIn("12 files renamed to *.adapttestlocked", f.evidence)

    def test_calibration(self):
        self.expect(self.ransom(note=False), 8)
        self.expect(self.ransom(note=False, attributed=False), 6)
        self.expect(self.ransom(n=5, note=False), None)
        self.expect(self.ransom(n=0), 6)

    def test_background_document_churn(self):
        rep = base_report()
        for i in range(30):
            add_file(rep, rf"{DOCS}\ADAPTTest_sync_{i}.xlsx", action="modified", pid=7000)
        f = self.run_sig(rep)
        self.assertTrue(f is None or f.severity < 5, f and f.evidence)


class BeaconingTests(BuiltinCase):
    cls = B.Beaconing

    @staticmethod
    def calls(times):
        rep = base_report()
        rep.dynamic["api_trace"] = {"calls": [{"api": "ws2_32.dll!connect", "t": t} for t in times]}
        return rep

    def test_api_timestamps(self):
        f = self.expect(self.calls([5.0 + i * 30.0 for i in range(6)]), 6)
        self.assertIn("API connect: 6 connections every 30.0s (variation 0.00)", f.evidence)
        self.assertIn("T1071", f.mitre)
        self.expect(self.calls([i * 30.0 for i in range(12)]), 7)

    def test_irregular_or_too_few(self):
        self.expect(self.calls([0, 2, 47, 49, 160, 161, 300]), None)
        self.expect(self.calls([0, 30, 60, 90]), None)
        self.expect(self.calls([0, 0.1, 0.2, 0.3, 0.4, 0.45]), None)

    def test_pcap_syn_intervals(self):
        try:
            import dpkt
        except ImportError:
            self.skipTest("dpkt not installed")
        pcap = self.tmp / "ADAPTTest_signatures_beacon.pcap"
        with open(pcap, "wb") as fh:
            writer = dpkt.pcap.Writer(fh, linktype=dpkt.pcap.DLT_EN10MB)
            for i in range(6):
                tcp = dpkt.tcp.TCP(sport=50000 + i, dport=443, seq=1000 + i, flags=dpkt.tcp.TH_SYN)
                ip = dpkt.ip.IP(src=socket.inet_aton("10.0.2.15"), dst=socket.inet_aton("203.0.113.10"),
                                p=dpkt.ip.IP_PROTO_TCP, data=tcp)
                eth = dpkt.ethernet.Ethernet(src=b"\x00\x11\x22\x33\x44\x55", dst=b"\x66\x77\x88\x99\xaa\xbb",
                                             type=dpkt.ethernet.ETH_TYPE_IP, data=ip)
                writer.writepkt(bytes(eth), ts=1700000000.0 + i * 10.0)
        for attributed, severity in ((True, 6), (False, 4)):
            rep = base_report()
            rep.add_connection(Connection(protocol="tcp", dst_ip="203.0.113.10", dst_port=443, pid=4000,
                                          attributed=attributed))
            rep.network.pcap_path = str(pcap)
            f = self.expect(rep, severity)
            self.assertIn("203.0.113.10:443: 6 connections every 10.0s (variation 0.00)", f.evidence)


class DgaTests(BuiltinCase):
    cls = B.Dga

    def test_many_nxdomains(self):
        rep = base_report()
        for i in range(10):
            add_dns(rep, f"adapttest-host{i:02d}.com", rcode="NXDOMAIN", pid=4000, attributed=True)
        f = self.expect(rep, 7)
        self.assertIn("T1568.002", f.mitre)

    def test_random_labels(self):
        rep = base_report()
        for q in ("xkqzvbwpmtrhjd.com", "qpwlzmxnvbtkry.net", "zjvkqwxpbtmnhl.org"):
            add_dns(rep, q, rcode="NXDOMAIN", pid=4000)
        self.expect(rep, 7)

    def test_benign_lookups(self):
        rep = base_report()
        for q in ("adapttest-old.com", "adapttest-intranet.net", "printer.adapttest.org", "adapttest.example.com"):
            add_dns(rep, q, rcode="NXDOMAIN")
        for q in ("wpad.adapttest.lan", "adapttest.invalid", "adapttest-a.local", "adapttest-b.test"):
            add_dns(rep, q, rcode="NXDOMAIN")
        for q in ("d1x9qkzv7mwp3b.cloudfront.net", "a8kz3qv9xw2m1p.azureedge.net", "www.microsoft.com"):
            add_dns(rep, q, answers=["198.51.100.7"])
        for i in range(12):
            add_dns(rep, f"adapttest-noise{i}.com", rcode="NXDOMAIN", noise=True)
        self.expect(rep, None)


class AntiAnalysisTests(BuiltinCase):
    cls = B.AntiAnalysis
    STRINGS = ["VBoxService.exe", "vmtoolsd.exe", "wireshark.exe", "Procmon.exe", "SbieDll.dll", "x64dbg.exe"]

    def test_artefact_strings(self):
        rep = base_report()
        rep.static["strings"] = {"interesting": {"anti_analysis": list(self.STRINGS)}}
        f = self.expect(rep, 6)
        self.assertIn("T1497", f.mitre)
        rep.dynamic["api_trace"] = {"summary": {"IsDebuggerPresent": 1, "CheckRemoteDebuggerPresent": 1}}
        f = self.expect(rep, 7)
        self.assertIn("T1622", f.mitre)
        self.assertIn("anti-debug API: CheckRemoteDebuggerPresent", f.evidence)

    def test_common_apis_and_single_strings(self):
        rep = base_report()
        rep.dynamic["api_trace"] = {"summary": {"IsDebuggerPresent": 3, "GetTickCount": 10, "Sleep": 4}}
        rep.static["strings"] = {"rule_candidates": [{"value": "procmon"}]}
        self.expect(rep, None)
        rep.static["strings"]["rule_candidates"].append({"value": "fiddler"})
        f = self.run_sig(rep)
        self.assertTrue(f is not None and f.severity <= 4, f and f.evidence)


class ParentChildTests(BuiltinCase):
    cls = B.SuspiciousParentChild

    def test_office_spawns_powershell(self):
        rep = make_report(name="ADAPTTest_signatures.docm")
        word = r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"
        add_root(rep, image=word, command_line=f'"{word}" /n "{STAGING_DIR}\\ADAPTTest_signatures.docm"')
        add_proc(rep, 4100, 4000, POWERSHELL, "powershell.exe -NoProfile -Command Write-Output ADAPTTest_signatures")
        f = self.expect(rep, 8)
        self.assertIn("T1204.002", f.mitre)

    def test_browser_spawns_shell(self):
        rep = base_report()
        add_proc(rep, 4100, 4000, r"C:\Program Files\Google\Chrome\Application\chrome.exe")
        add_proc(rep, 4200, 4100, CMD, "cmd.exe /c echo ADAPTTest_signatures")
        self.assertIn("T1189", self.expect(rep, 7).mitre)

    def test_normal_children(self):
        rep = base_report()
        add_proc(rep, 4100, 4000, CMD, "cmd.exe /c echo ADAPTTest_signatures")
        add_proc(rep, 4101, 4000, r"C:\Windows\System32\conhost.exe")
        add_proc(rep, 4200, 6000, CMD, in_tree=False, parent_image=r"C:\Windows\explorer.exe")
        self.expect(rep, None)


class AutostartDroppedTests(BuiltinCase):
    cls = B.AutostartDropped
    DROP = ROAMING + r"\ADAPTTest_signatures\updater.exe"

    def report(self):
        rep = base_report()
        add_file(rep, self.DROP, pid=4000, attributed=True)
        return rep

    def test_run_key_to_dropped_file(self):
        rep = self.report()
        add_reg(rep, RUN_KEY, "ADAPTTest_signatures", f'"{self.DROP}" /background', pid=4000, attributed=True)
        f = self.expect(rep, 8)
        self.assertIn("T1547.001", f.mitre)

    def test_winlogon_and_scheduled_task(self):
        rep = self.report()
        add_reg(rep, r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "Userinit",
                rf"C:\Windows\system32\userinit.exe,{self.DROP}", pid=4000)
        self.assertIn("T1547.004", self.expect(rep, 8).mitre)
        rep = base_report()
        add_cmd(rep, r'schtasks /create /tn ADAPTTest_signatures_Task /tr "C:\Users\Public\ADAPTTest_signatures.exe" '
                     r'/sc onlogon', pid=4000)
        self.assertIn("T1053.005", self.expect(rep, 8).mitre)

    def test_unrelated_autostart_values(self):
        rep = self.report()
        add_reg(rep, RUN_KEY, "ADAPTTest_vendor", r'"C:\Program Files\ADAPTTest Vendor\tray.exe"', pid=4000)
        add_reg(rep, r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "LastUsedUsername", self.DROP)
        add_reg(rep, RUN_KEY, "ADAPTTest_noise", self.DROP, noise=True)
        add_reg(rep, RUN_KEY, "ADAPTTest_deleted", self.DROP, action="value_deleted")
        self.expect(rep, None)


if __name__ == "__main__":
    unittest.main()
