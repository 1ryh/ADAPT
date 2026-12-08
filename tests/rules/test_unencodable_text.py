"""Rule generators with text that cannot be encoded as UTF-8.

A lone UTF-16 surrogate (``"\\ud800"``) can reach a report through a file, registry, process or mutex name with an
unpaired surrogate. Each generator must still produce its other rules, and every rule it writes must be valid UTF-8
text (values that cannot be expressed are left out or escaped).

Run:  .\\.venv\\Scripts\\python.exe -m unittest tests.rules.test_unencodable_text -v
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.rules import _rules_fixtures as F  # noqa: E402
from adapt.core.models import (IOC, CommandEvent, DnsRecord, FileEvent, HttpRequest, ProcessInfo,  # noqa: E402
                               RegistryEvent, TlsSession)
from adapt.plugins.rules.sigma_rules import SigmaRuleGenerator  # noqa: E402
from adapt.plugins.rules.snort_rules import SnortRuleGenerator  # noqa: E402
from adapt.plugins.rules.yara_rules import YaraRuleGenerator  # noqa: E402

ODD = "odd\ud800name"


def odd_report(tmp: Path):
    rep = F.build_pe_report(tmp)
    rep.iocs += [
        IOC(type="mutex", value="Mutex_" + ODD, sources=["dynamic:handles"], confidence="high"),
        IOC(type="file_path", value="C:\\Users\\Public\\" + ODD + ".exe", sources=["dynamic:files"],
            confidence="high"),
        IOC(type="registry_key", value="HKCU\\Software\\" + ODD, sources=["dynamic:registry"], confidence="high"),
        IOC(type="user_agent", value="Agent " + ODD, sources=["dynamic:http"], confidence="high"),
        IOC(type="url", value="http://" + F.DOMAIN + "/" + ODD, sources=["dynamic:http"], confidence="high"),
        IOC(type="domain", value=ODD + ".invalid", sources=["dynamic:dns"], confidence="high"),
    ]
    rep.dynamic["handles"]["mutexes"].append({"pid": 1000, "process": rep.sample.name, "name": "Mutex_" + ODD})
    rep.files.append(FileEvent(action="created", path="C:\\Users\\Public\\" + ODD + ".exe", size=5, pid=1000,
                               attributed=True))
    rep.registry.append(RegistryEvent(action="value_set", key="HKCU\\Software\\" + ODD, value_name="v" + ODD,
                                      data="d" + ODD, data_type="REG_SZ", pid=1000, attributed=True))
    rep.processes.append(ProcessInfo(pid=1010, ppid=1000, name=ODD + ".exe", image="C:\\Temp\\" + ODD + ".exe",
                                     command_line="C:\\Temp\\" + ODD + ".exe --flag " + ODD))
    rep.commands.append(CommandEvent(kind="process", command="cmd.exe /c echo " + ODD, interpreter="cmd.exe",
                                     pid=1010, source="procmon"))
    rep.static["strings"]["rule_candidates"] += [
        {"value": "marker " + ODD + " text", "encoding": "ascii", "offset": 10, "score": 9, "reason": "unique"},
        {"value": "wide " + ODD + " text", "encoding": "wide", "offset": 20, "score": 9, "reason": "unique"},
    ]
    rep.dynamic["memory"]["interesting_strings"].append("memory " + ODD)
    odd_path = "/odd" + ODD + ".php"
    rep.network.http.append(HttpRequest(method="GET", host=F.DOMAIN, uri=odd_path, url="http://" + F.DOMAIN + odd_path,
                                        user_agent="Agent " + ODD, dst_ip=F.PUBLIC_IP, dst_port=80, pid=1002,
                                        process="powershell.exe", attributed=True))
    rep.network.dns.append(DnsRecord(query=ODD + ".invalid", answers=[F.PUBLIC_IP], pid=1002, attributed=True))
    rep.network.tls.append(TlsSession(sni=ODD + ".invalid", dst_ip=F.PUBLIC_IP, dst_port=443, pid=1004,
                                      attributed=True))
    return rep


class UnencodableTextTests(F.RulesTestCase):
    def check(self, cls) -> list:
        clean_dir, odd_dir = self.tmp / "clean", self.tmp / "odd"
        clean_dir.mkdir()
        odd_dir.mkdir()
        clean = self.run_gen(cls, F.build_pe_report(clean_dir))[2]
        rules = self.run_gen(cls, odd_report(odd_dir))[2]
        self.assertTrue(rules, f"{cls.__name__} produced no rules")
        self.assertGreaterEqual(len(rules), len(clean))               # the odd values do not cost other rules
        for rule in rules:
            rule.content.encode("utf-8")                              # strict: every rule is valid UTF-8 text
        return rules

    def test_sigma(self):
        self.check(SigmaRuleGenerator)

    def test_snort(self):
        self.check(SnortRuleGenerator)

    def test_yara(self):
        self.check(YaraRuleGenerator)


if __name__ == "__main__":
    unittest.main()
