"""Every YAML field source (docs/PLUGIN_DEVELOPMENT.md section 5) and robustness against odd report shapes."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

import yaml

if str(Path(__file__).resolve().parents[2]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from adapt.core.models import Connection, HttpRequest, TlsSession  # noqa: E402
from tests.signatures._helpers import (STAGED, SignatureTestCase, add_cmd, add_dns, add_file, add_proc,  # noqa: E402
                                       add_reg, add_root, encoded_ps, make_report)

JA3 = "e7d705a3286e19ea42f587b344ee6865"
RUN_KEY = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
DOC = r"C:\Users\analyst\Documents\ADAPTTest_doc.docx"

#: id -> (field, operators, expected evidence or None = only "fires")
CASES = {
    "F-PORT-STR": ("network.port", {"equals": "4444"}, ["203.0.113.10:4444 (tcp)"]),
    "F-PORT-INT": ("network.port", {"equals": 4444}, ["203.0.113.10:4444 (tcp)"]),
    "F-IP-CONN": ("network.ip", {"equals": "203.0.113.10"}, ["203.0.113.10"]),
    "F-IP-HTTP": ("network.ip", {"equals": "203.0.113.20"}, ["203.0.113.20"]),
    "F-IP-TLS": ("network.ip", {"equals": "203.0.113.30"}, ["203.0.113.30"]),
    "F-DOM-DNS": ("network.domain", {"equals": "dns.adapttest.invalid"}, ["dns.adapttest.invalid"]),
    "F-DOM-HTTP": ("network.domain", {"equals": "http.adapttest.invalid"}, ["http.adapttest.invalid"]),
    "F-DOM-SNI": ("network.domain", {"equals": "sni.adapttest.invalid"}, ["sni.adapttest.invalid"]),
    "F-DOM-CONN": ("network.domain", {"equals": "conn.adapttest.invalid"}, ["conn.adapttest.invalid"]),
    "F-URL": ("network.url", {"contains": "/ADAPTTest_signatures/gate.php"}, None),
    "F-UA": ("network.user_agent", {"contains": "ADAPTTest-Agent"}, ["Mozilla/5.0 ADAPTTest-Agent/1.0"]),
    "F-JA3": ("network.ja3", {"equals": JA3}, [f"{JA3} (sni.adapttest.invalid)"]),
    "F-MUTEX": ("mutex", {"endswith": "ADAPTTest_signatures_mutex"}, [r"Global\ADAPTTest_signatures_mutex"]),
    "F-PIPE": ("pipe", {"contains": "ADAPTTest_signatures_pipe"}, [r"\\.\pipe\ADAPTTest_signatures_pipe"]),
    "F-IOC-DOMAIN": ("ioc.domain", {"equals": "ioc.adapttest.invalid"}, ["ioc.adapttest.invalid"]),
    "F-IMPORT": ("import", {"equals": "VirtualAllocEx"}, ["KERNEL32.dll!VirtualAllocEx"]),
    "F-IMPORT-DLL": ("import", {"equals": "kernel32.dll!VirtualAllocEx"}, ["KERNEL32.dll!VirtualAllocEx"]),
    "F-API": ("api", {"equals": "CreateRemoteThread"}, ["CreateRemoteThreadW (2 call(s))"]),
    "F-API-CALLS": ("api", {"equals": "NtCreateThreadEx"}, ["NtCreateThreadEx (1 call(s))"]),
    "F-YARA-STATIC": ("yara", {"equals": "ADAPTTest_static_rule"}, ["ADAPTTest_static_rule"]),
    "F-YARA-DROPPED": ("yara", {"equals": "ADAPTTest_dropped_rule"},
                       ["ADAPTTest_dropped_rule (dropped file ADAPTTest_drop.exe)"]),
    "F-STR-INTERESTING": ("string", {"contains": "ADAPTTest_str_interesting"}, None),
    "F-STR-CANDIDATE": ("string", {"equals": "ADAPTTest_str_candidate"}, ["ADAPTTest_str_candidate"]),
    "F-STR-SHARED": ("string", {"equals": "ADAPTTest_str_shared"}, ["ADAPTTest_str_shared"]),
    "F-STR-FLOSS": ("string", {"equals": "ADAPTTest_str_floss"}, ["ADAPTTest_str_floss"]),
    "F-STR-MEMORY": ("string", {"equals": "ADAPTTest_str_memory"}, ["ADAPTTest_str_memory"]),
    "F-PROC-IMAGE": ("process.image", {"equals": STAGED}, [STAGED]),
    "F-PROC-NAME": ("process.name", {"equals": "cmd.exe"}, ["cmd.exe"]),
    "F-PROC-CMD": ("process.command_line", {"contains": "echo ADAPTTest"},
                   ["cmd.exe /c echo ADAPTTest_signatures"]),
    "F-PARENT": ("process.parent_image", {"endswith": r"\ADAPTTest_signatures.exe"},
                 [STAGED + r" -> C:\Windows\System32\cmd.exe"]),
    "F-PARENT-ROOT": ("process.parent_image", {"endswith": r"\ADAPT.exe"}, "absent"),
    "F-REG-KEY": ("registry.key", {"equals": RUN_KEY}, [rf"{RUN_KEY}\ADAPTTest_signatures = {STAGED}"]),
    "F-REG-PATH": ("registry.path", {"endswith": r"\CurrentVersion\Run\ADAPTTest_signatures"}, None),
    "F-REG-VALUE": ("registry.value_name", {"equals": "ADAPTTest_signatures"}, None),
    "F-REG-DATA": ("registry.data", {"endswith": r"\ADAPTTest_signatures.exe"}, None),
    "F-FILE": ("file.path", {"endswith": ".ADAPTTestlocked"}, [DOC + " -> " + DOC + ".ADAPTTestlocked"]),
    "F-CMD": ("command", {"startswith": "powershell.exe -enc"}, None),
    "F-CMD-DECODED": ("command", {"contains": "ADAPTTest_decoded_marker"},
                      ["Write-Output ADAPTTest_decoded_marker"]),
}


def cases_yaml(*extra: dict) -> str:
    sigs = [{"id": sid, "name": f"field source {sid}", "severity": 2,
             "conditions": [dict(field=field, **ops)]} for sid, (field, ops, _) in CASES.items()]
    return yaml.safe_dump({"signatures": sigs + list(extra)}, sort_keys=False)


def rich_report():
    rep = make_report(staged=STAGED)
    root = add_root(rep)
    root.parent_image = r"C:\Program Files\ADAPT\ADAPT.exe"
    add_proc(rep, 4100, 4000, r"C:\Windows\System32\cmd.exe", "cmd.exe /c echo ADAPTTest_signatures")
    add_cmd(rep, "powershell.exe -enc " + encoded_ps("Write-Output ADAPTTest_decoded_marker"), pid=4000,
            decoded="Write-Output ADAPTTest_decoded_marker")
    add_reg(rep, RUN_KEY, "ADAPTTest_signatures", STAGED, pid=4000, attributed=True)
    add_file(rep, DOC, action="renamed", new_path=DOC + ".ADAPTTestlocked", pid=4000)
    add_dns(rep, "dns.adapttest.invalid", rcode="NXDOMAIN", pid=4000)
    rep.add_connection(Connection(protocol="tcp", dst_ip="203.0.113.10", dst_port=4444,
                                  domain="conn.adapttest.invalid", pid=4000))
    rep.add_http(HttpRequest(method="POST", host="http.adapttest.invalid:8080", uri="/ADAPTTest_signatures/gate.php",
                             url="http://http.adapttest.invalid:8080/ADAPTTest_signatures/gate.php",
                             user_agent="Mozilla/5.0 ADAPTTest-Agent/1.0", dst_ip="203.0.113.20", dst_port=8080))
    rep.add_tls(TlsSession(sni="sni.adapttest.invalid", dst_ip="203.0.113.30", ja3=JA3))
    rep.add_ioc("mutex", r"Global\ADAPTTest_signatures_mutex", "dynamic:handles")
    rep.add_ioc("pipe", r"\\.\pipe\ADAPTTest_signatures_pipe", "dynamic:handles")
    rep.add_ioc("domain", "ioc.adapttest.invalid", "static:strings")
    rep.static["pe"] = {"imports": {"KERNEL32.dll": ["VirtualAllocEx", "WriteProcessMemory"]}}
    rep.static["yara_scan"] = {"matches": [{"rule": "ADAPTTest_static_rule", "tags": []}]}
    rep.static["strings"] = {"interesting": {"urls": ["http://ADAPTTest_str_interesting.invalid/"],
                                             "suspicious_keywords": {"misc": ["ADAPTTest_str_interesting_kw"]}},
                             "rule_candidates": [{"value": "ADAPTTest_str_candidate", "score": 5}]}
    rep.static["floss"] = {"decoded_strings": [{"string": "ADAPTTest_str_floss", "address": "0x401000"}]}
    rep.dynamic["memory"] = {"interesting_strings": [{"string": "ADAPTTest_str_memory", "pid": 4000}]}
    rep.dynamic["dropped_files"] = [{"path": r"C:\Users\Public\ADAPTTest_drop.exe",
                                     "yara": [{"rule": "ADAPTTest_dropped_rule"}]}]
    rep.dynamic["api_trace"] = {"summary": {"kernel32.dll!CreateRemoteThreadW": 2},
                                "calls": [{"api": "ntdll.dll!NtCreateThreadEx", "args": []}]}
    return rep


class FieldSourceTests(SignatureTestCase):
    def test_every_field_source(self):
        found, ctx = self.run_yaml(rich_report(), cases_yaml(), shared={"strings": [(0x10, "ADAPTTest_str_shared")]})
        self.assertEqual(ctx.report.warnings, [])
        for sid, (_field, _ops, expected) in CASES.items():
            with self.subTest(sid):
                if expected == "absent":
                    self.assertNotIn(sid, found)
                    continue
                self.assertIn(sid, found)
                self.assertEvidenceSafe(found[sid])
                if expected is not None:
                    self.assertEqual(found[sid].evidence, expected)
        self.assertEqual(len(found["F-STR-INTERESTING"].evidence), 2)

    def test_whitelisted_network_values_are_noise(self):
        rep = make_report()
        rep.add_connection(Connection(protocol="udp", dst_ip="8.8.8.8", dst_port=53))
        rep.add_http(HttpRequest(method="GET", host="www.microsoft.com", uri="/", dst_ip="203.0.113.40",
                                 user_agent="ADAPTTest-Agent"))
        rep.add_ioc("domain", "download.windowsupdate.com", "static:strings")
        text = yaml.safe_dump({"signatures": [
            {"id": "W-1", "name": "w", "severity": 2, "conditions": [
                {"field": "network.ip", "equals": "8.8.8.8"}, {"field": "network.port", "equals": "53"},
                {"field": "network.url", "contains": "microsoft"}, {"field": "network.user_agent", "contains": "ADAPT"},
                {"field": "ioc.domain", "contains": "windowsupdate"}]}]})
        found, _ = self.run_yaml(rep, text)
        self.assertEqual(found, {})

    def test_odd_report_shapes_never_fail(self):
        rep = make_report()
        rep.static.update({"pe": {"imports": "not-a-mapping"}, "strings": ["not", "a", "dict"],
                           "yara_scan": {"matches": [None, {"rule": None}, "ADAPTTest_plain_rule"]},
                           "floss": "not-a-structure"})
        rep.dynamic.update({"api_trace": "garbage", "dropped_files": {"not": "a list"},
                            "memory": {"interesting_strings": [None, 5, ("pid", "ADAPTTest_tuple_string")]}})
        found, ctx = self.run_yaml(rep, cases_yaml(
            {"id": "ODD-YARA", "name": "plain yara rule", "severity": 2,
             "conditions": [{"field": "yara", "equals": "ADAPTTest_plain_rule"}]},
            {"id": "ODD-STR", "name": "tuple memory string", "severity": 2,
             "conditions": [{"field": "string", "equals": "ADAPTTest_tuple_string"}]}))
        self.assertEqual(set(found), {"ODD-YARA", "ODD-STR"})
        self.assertEqual(ctx.report.warnings, [])


if __name__ == "__main__":
    unittest.main()
