"""Tests for the Snort 2.9 / Snort 3 rule generator (adapt/plugins/rules/snort_rules.py).

Run:  .\\.venv\\Scripts\\python.exe -m unittest tests.rules.test_snort -v
      .\\.venv\\Scripts\\python.exe tests\\run_all.py rules -v
"""

from __future__ import annotations

import dataclasses
import json
import re
import sys
import types
import unittest
import zlib
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.rules import _rules_fixtures as F  # noqa: E402
from adapt.core.models import GeneratedRule  # noqa: E402
from adapt.plugins.rules import _common as C  # noqa: E402
from adapt.plugins.rules import snort_rules as SN  # noqa: E402
from adapt.plugins.rules.snort_rules import SnortRuleGenerator  # noqa: E402

BASE = 1000000
STEM = "ADAPTTest_rules_sample"
H = "alert tcp $HOME_NET any -> $EXTERNAL_NET 80 ("
GOOD = H + 'msg:"x"; content:"abc"; sid:1000001; rev:1;)'

#: rule names (``<kind>:<indicator>``) of the PE fixture in generation order -> expected SID
PE_SIDS = {
    "dns:adapttest.invalid": 1851731,
    "dns:www.adapttest.invalid": 1416176,
    "http_host:adapttest.invalid": 1377731,
    "http_host:www.adapttest.invalid": 1049610,
    "http_uri:adapttest.invalid/gate.php": 1185442,
    "http_uri:www.adapttest.invalid/submit.php": 1731608,
    "http_user_agent:ADAPTTest-Agent/1.0": 1358018,
    "tls_sni:adapttest.invalid": 1428738,
    "ip:93.184.216.34": 1038840,
    "payload:tcp/8443/ADAPTTEST-BEACON v1 id=42": 1199250,
}
PE_NAMES = list(PE_SIDS)
SCRIPT_NAMES = ["dns:adapttest.invalid", "http_host:adapttest.invalid", "http_uri:adapttest.invalid/stage2.ps1"]
#: values of the PE fixture that must not appear in Snort rules (besides the shared noise markers)
EXTRA_MARKERS = ("www.microsoft.com", "192.168.1.1", "ADAPTNOISE", "23.1.2.3", "Microsoft-CryptoAPI", "pkiops")


# ----------------------------------------------------------------- helpers
def by_version(rules: list, version: int) -> list:
    return [r for r in rules if r.rule_type == f"snort{version}"]


def rule_lines(text: str) -> list[str]:
    """Rule lines of a rule / rules file (comments and blank lines skipped)."""
    return [ln for ln in str(text).splitlines() if ln.strip() and not ln.lstrip().startswith("#")]


def sid_of(line: str) -> int:
    found = re.search(r"(?<![A-Za-z0-9_])sid:(\d+);", line)
    return int(found.group(1)) if found else -1


def today_tag() -> str:
    return C.today().strftime("%Y_%m_%d")


# ----------------------------------------------------------------- generator
class SnortGeneratorTests(F.RulesTestCase):

    def pe_rules(self, settings=None, options=None, name="ADAPTTest_rules_sample.exe", variant="", verdict=None):
        rep = F.build_pe_report(self.tmp, name, variant)
        if verdict is not None:
            rep.verdict = verdict
        gen, ctx, rules = self.run_gen(SnortRuleGenerator, rep, settings, options)
        return rep, gen, rules

    def script_rules(self, settings=None, options=None):
        rep = F.build_script_report(self.tmp)
        gen, ctx, rules = self.run_gen(SnortRuleGenerator, rep, settings, options)
        return rep, gen, rules

    def rule(self, rules: list, version: int, name: str) -> GeneratedRule:
        found = [r for r in by_version(rules, version) if r.name == name]
        self.assertEqual(len(found), 1, f"expected one snort{version} rule {name!r} in {[r.name for r in rules]}")
        return found[0]

    def line(self, rules: list, version: int, name: str) -> str:
        return SN.rule_line(self.rule(rules, version, name).content)

    # ----------------------------------------------------------- rule set
    def test_rule_set_for_pe_report(self):
        rep, gen, rules = self.pe_rules()
        sha = rep.sample.sha256
        self.assertEqual(rep.warnings, [])
        self.assertEqual(len(rules), 2 * len(PE_NAMES))
        for version in (2, 3):
            subset = by_version(rules, version)
            self.assertEqual([r.name for r in subset], PE_NAMES)
            label = SN.VERSION_LABELS[version]
            for r in subset:
                with self.subTest(version=version, rule=r.name):
                    kind, indicator = r.name.split(":", 1)
                    self.assertIs(r.validated, True)
                    self.assertEqual(r.validation_message, f"built-in Snort {label} syntax check passed")
                    self.assertEqual(r.extra["kind"], kind)
                    self.assertEqual(r.extra["indicator"], indicator)
                    self.assertEqual(r.extra["version"], version)
                    self.assertEqual(r.extra["sha256"], sha)
                    self.assertEqual(r.extra["classtype"], "trojan-activity")
                    self.assertEqual(r.extra["sid"], PE_SIDS[r.name])
                    self.assertNotIn("priority", r.extra)          # malicious: classtype priority
                    self.assertTrue(r.based_on and all(isinstance(s, str) for s in r.based_on), r.based_on)
                    lines = rule_lines(r.content)
                    self.assertEqual(len(lines), 1, r.content)
                    line = lines[0]
                    self.assertEqual(SN.check_rule(line, version), (True, "ok"))
                    self.assertTrue(line.startswith("alert "), line)
                    self.assertIn(f'(msg:"ADAPT {STEM} {kind} ', line)
                    self.assertEqual(r.description, re.search(r'msg:"([^"]*)"', line).group(1))
                    for part in ("classtype:trojan-activity;", f"adapt_sha256 {sha}", f"created_at {today_tag()}",
                                 f"sid:{PE_SIDS[r.name]};", "rev:1;)"):
                        self.assertIn(part, line)
                    self.assertNotIn("priority:", line)
                    self.assertTrue(line.endswith("rev:1;)"), line)
        json.dumps([dataclasses.asdict(r) for r in rules])

    def test_exact_dns_rules(self):
        rep, gen, rules = self.pe_rules()
        sha, day = rep.sample.sha256, today_tag()
        head = (f'alert udp $HOME_NET any -> any 53 (msg:"ADAPT {STEM} dns adapttest.invalid"; flow:to_server; '
                f'byte_test:1,!&,0xF8,2; content:"|09|adapttest|07|invalid|00|"')
        self.assertEqual(self.rule(rules, 2, "dns:adapttest.invalid").content,
                         head + f"; nocase; fast_pattern; classtype:trojan-activity; metadata:service dns, "
                                f"adapt_sha256 {sha}, created_at {day}; sid:1851731; rev:1;)")
        self.assertEqual(self.rule(rules, 3, "dns:adapttest.invalid").content,
                         head + f",fast_pattern,nocase; classtype:trojan-activity; metadata:adapt_sha256 {sha}, "
                                f"created_at {day}; service:dns; sid:1851731; rev:1;)")
        self.assertIn('content:"|03|www|09|adapttest|07|invalid|00|"',
                      self.line(rules, 2, "dns:www.adapttest.invalid"))

    def test_http_rules_snort2_syntax(self):
        rep, gen, rules = self.pe_rules()
        sha = rep.sample.sha256
        host = self.line(rules, 2, "http_host:adapttest.invalid")
        self.assertTrue(host.startswith(
            f'alert tcp $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS (msg:"ADAPT {STEM} http_host adapttest.invalid"; '
            'flow:established,to_server; content:"Host|3A 20|adapttest.invalid|0D 0A|"; http_header; nocase; '
            f'fast_pattern; classtype:trojan-activity; metadata:service http, adapt_sha256 {sha}, '), host)
        uri = self.line(rules, 2, "http_uri:adapttest.invalid/gate.php")
        self.assertIn(f'msg:"ADAPT {STEM} http_uri GET adapttest.invalid/gate.php";', uri)
        self.assertIn('flow:established,to_server; content:"GET"; http_method; content:"/gate.php"; http_uri; nocase; '
                      'fast_pattern; content:"Host|3A 20|adapttest.invalid|0D 0A|"; http_header; nocase;', uri)
        post = self.line(rules, 2, "http_uri:www.adapttest.invalid/submit.php")
        self.assertIn('content:"POST"; http_method; content:"/submit.php"; http_uri; nocase; fast_pattern; '
                      'content:"Host|3A 20|www.adapttest.invalid|0D 0A|"; http_header; nocase;', post)
        agent = self.line(rules, 2, "http_user_agent:ADAPTTest-Agent/1.0")
        self.assertIn('flow:established,to_server; content:"User-Agent|3A 20|ADAPTTest-Agent/1.0|0D 0A|"; '
                      'http_header; fast_pattern;', agent)
        for line in (host, uri, post, agent):
            self.assertIn("metadata:service http, ", line)
            self.assertNotIn("service:", line)
            self.assertNotIn("http_header:field", line)

    def test_http_rules_snort3_syntax(self):
        rep, gen, rules = self.pe_rules()
        host = self.line(rules, 3, "http_host:adapttest.invalid")
        self.assertIn('-> $EXTERNAL_NET $HTTP_PORTS (msg:"ADAPT ' + STEM + ' http_host adapttest.invalid"; '
                      'flow:established,to_server; http_header:field host; content:"adapttest.invalid",depth 17,'
                      'nocase; classtype:trojan-activity; metadata:adapt_sha256 ', host)
        self.assertIn("; service:http; sid:1377731; rev:1;)", host)
        uri = self.line(rules, 3, "http_uri:adapttest.invalid/gate.php")
        self.assertIn('flow:established,to_server; http_method; content:"GET"; http_uri; content:"/gate.php",'
                      'fast_pattern,nocase; http_header:field host; content:"adapttest.invalid",depth 17,nocase;', uri)
        post = self.line(rules, 3, "http_uri:www.adapttest.invalid/submit.php")
        self.assertIn('http_method; content:"POST"; http_uri; content:"/submit.php",fast_pattern,nocase; '
                      'http_header:field host; content:"www.adapttest.invalid",depth 21,nocase;', post)
        agent = self.line(rules, 3, "http_user_agent:ADAPTTest-Agent/1.0")
        self.assertIn('http_header:field user-agent; content:"ADAPTTest-Agent/1.0",depth 19;', agent)
        for line in (host, uri, post, agent):
            self.assertIn("; service:http;", line)
            self.assertNotIn("metadata:service", line)
            self.assertNotIn("; nocase;", line)
            self.assertNotIn("; http_uri; nocase", line)

    def test_tls_ip_and_payload_rules(self):
        rep, gen, rules = self.pe_rules()
        for version, sni_tail, service in ((2, "; nocase; fast_pattern;", "metadata:service ssl, "),
                                           (3, ",fast_pattern,nocase;", "; service:ssl;")):
            with self.subTest(version=version):
                tls = self.line(rules, version, "tls_sni:adapttest.invalid")
                self.assertTrue(tls.startswith(
                    f'alert tcp $HOME_NET any -> $EXTERNAL_NET 443 (msg:"ADAPT {STEM} tls_sni adapttest.invalid"; '
                    'flow:established,to_server; ssl_state:client_hello; content:"|00 00 11|adapttest.invalid"'
                    + sni_tail), tls)
                self.assertIn(service, tls)
                ip = self.line(rules, version, "ip:93.184.216.34")
                self.assertTrue(ip.startswith(
                    f'alert tcp $HOME_NET any -> 93.184.216.34 any (msg:"ADAPT {STEM} ip 93.184.216.34"; '
                    'flags:S,CE; classtype:trojan-activity; metadata:adapt_sha256 '), ip)
                self.assertNotIn("service", ip)
                payload = self.line(rules, version, "payload:tcp/8443/ADAPTTEST-BEACON v1 id=42")
                self.assertIn(f'-> $EXTERNAL_NET 8443 (msg:"ADAPT {STEM} payload tcp/8443 ADAPTTEST-BEACON v1 id=42"; '
                              'flow:established,to_server; content:"ADAPTTEST-BEACON v1 id=42"', payload)
                self.assertIn('; depth:25; fast_pattern;' if version == 2 else ',depth 25,fast_pattern;', payload)
                self.assertNotIn("|0D 0A|", payload)       # the CR LF after the beacon is not part of the content

    def test_ja3_comment_only_above_tls_rules(self):
        rep, gen, rules = self.pe_rules()
        for r in rules:
            with self.subTest(rule=r.rule_type + " " + r.name):
                lines = r.content.splitlines()
                if r.name.startswith("tls_sni:"):
                    self.assertEqual(len(lines), 2)
                    self.assertTrue(lines[0].startswith(f"# JA3 {F.JA3} observed with SNI adapttest.invalid"),
                                    lines[0])
                    self.assertIn("not supported natively by Snort", lines[0])
                    self.assertEqual(r.extra["ja3"], [F.JA3])
                    self.assertNotIn(F.JA3, lines[1])
                    self.assertNotIn("ja3", lines[1].lower())
                else:
                    self.assertEqual(len(lines), 1)
                    self.assertNotIn("ja3", r.content.lower())
                    self.assertNotIn("ja3", r.extra)

    def test_no_noise_whitelisted_or_private_values(self):
        rep, gen, rules = self.pe_rules()
        text = "\n".join(r.content for r in rules) + "\n" + "\n".join(r.name for r in rules)
        self.assertNoMarkers(text, EXTRA_MARKERS)
        self.assertNotIn("dns:www.microsoft.com", [r.name for r in rules])
        self.assertFalse([r for r in rules if F.FLAGGED_WHITELISTED_DOMAIN in r.name])

    def test_empty_report_produces_no_rules(self):
        rep = F.build_empty_report(self.tmp)
        gen, ctx, rules = self.run_gen(SnortRuleGenerator, rep)
        self.assertEqual(rules, [])
        self.assertEqual(rep.warnings, [])
        self.assertEqual(gen.output_files(rules), {})

    # ------------------------------------------------------- files / render
    def test_output_files_and_render(self):
        rep, gen, rules = self.pe_rules()
        files = gen.output_files(rules)
        self.assertEqual(sorted(files), ["_snort2.rules", "_snort3.rules"])
        for version in (2, 3):
            subset = files[f"_snort{version}.rules"]
            self.assertEqual(subset, by_version(rules, version))
            text = gen.render_file(subset, "# ADAPT test header\n# second header line")
            self.assertTrue(text.startswith("# ADAPT test header\n# second header line\n\n"), text[:80])
            self.assertTrue(text.endswith(")\n"))
            self.assertEqual(SN.check_rules_text(text, version), [])
            for r in subset:
                self.assertIn(r.content, text)               # no renumbering without collisions
            self.assertEqual(len(rule_lines(text)), len(PE_NAMES))
            self.assertEqual(text.count("# JA3 "), 1)
        self.assertEqual(gen.render_file([], "# only a header"), "# only a header\n")
        self.assertEqual(gen.render_file([]), "\n")

    def test_combined_multi_sample_file(self):
        rep1, gen, first = self.pe_rules()
        rep2, _, second = self.pe_rules(name="ADAPTTest_rules_sample2.exe", variant="B")
        self.assertNotEqual(rep1.sample.sha256, rep2.sample.sha256)
        self.assertEqual([r.name for r in first], [r.name for r in second])
        self.assertEqual([r.extra["sid"] for r in first], [r.extra["sid"] for r in second])
        rep3, _, third = self.script_rules()
        for version in (2, 3):
            with self.subTest(version=version):
                subset = by_version(first + second + third, version)
                text = gen.render_file(subset, "# ADAPT combined test file")
                self.assertEqual(SN.check_rules_text(text, version), [])
                lines = rule_lines(text)
                self.assertEqual(len(lines), len(PE_NAMES) + 1)   # + the script's stage2.ps1 URI rule
                sids = [sid_of(line) for line in lines]
                self.assertEqual(len(sids), len(set(sids)))
                self.assertNotIn("ADAPTTest_rules_sample2 ", text)   # first sample's rule wins per name

    # ------------------------------------------------------------------ SIDs
    def test_sids_are_deterministic(self):
        _, _, first = self.pe_rules()
        _, _, other = self.pe_rules(name="ADAPTTest_rules_other.exe")
        _, _, again = self.pe_rules()
        self.assertEqual([(r.name, r.extra["sid"]) for r in first], [(r.name, r.extra["sid"]) for r in other])
        self.assertEqual([r.content for r in first], [r.content for r in again])
        for version in (2, 3):
            subset = by_version(first, version)
            sids = [r.extra["sid"] for r in subset]
            self.assertEqual(len(set(sids)), len(PE_NAMES))
            for r in subset:
                sid = sid_of(SN.rule_line(r.content))
                self.assertEqual(sid, r.extra["sid"])
                self.assertTrue(BASE <= sid < BASE + SN.SID_SPAN, sid)
                self.assertEqual(sid, SN.sid_for(r.name, BASE))
        v2 = {r.name: r.extra["sid"] for r in by_version(first, 2)}
        v3 = {r.name: r.extra["sid"] for r in by_version(first, 3)}
        self.assertEqual(v2, v3)
        self.assertEqual(v2["dns:adapttest.invalid"], BASE + zlib.crc32(b"dns:adapttest.invalid") % SN.SID_SPAN)
        self.assertEqual(v2["dns:adapttest.invalid"], 1851731)

    def test_sid_collisions_are_probed_within_one_generation(self):
        fake_zlib = types.SimpleNamespace(crc32=lambda data: 12345)   # every name hashes to the same SID
        with mock.patch.object(SN, "zlib", fake_zlib):
            rep, gen, rules = self.pe_rules()
        for version in (2, 3):
            sids = [r.extra["sid"] for r in by_version(rules, version)]
            self.assertEqual(sids, list(range(BASE + 12345, BASE + 12345 + len(PE_NAMES))))
            text = gen.render_file(by_version(rules, version))
            self.assertEqual(SN.check_rules_text(text, version), [])

    # -------------------------------------------------------------- settings
    def test_version_setting(self):
        expected = {"2": ("snort2",), "2.9": ("snort2",), "3": ("snort3",), "snort3": ("snort3",),
                    3: ("snort3",), "both": ("snort2", "snort3")}
        for value, types_ in expected.items():
            with self.subTest(version=value):
                rep, gen, rules = self.pe_rules(settings={"rules.snort.version": value})
                self.assertEqual(sorted({r.rule_type for r in rules}), list(types_))
                self.assertEqual(sorted(gen.output_files(rules)), [f"_{t}.rules" for t in types_])
                for r in rules:
                    self.assertEqual(r.extra["version"], int(r.rule_type[-1]))
                self.assertEqual(len(rules), len(PE_NAMES) * len(types_))

    def test_ip_rules_can_be_disabled(self):
        rep, gen, rules = self.pe_rules(settings={"rules.snort.include_ip_rules": False})
        self.assertFalse([r for r in rules if r.name.startswith("ip:")])
        self.assertEqual(len(by_version(rules, 3)), len(PE_NAMES) - 1)
        self.assertNotIn(f"-> {F.PUBLIC_IP} ", "\n".join(r.content for r in rules))

    def test_sid_base_classtype_and_reference(self):
        rep, gen, rules = self.pe_rules(settings={"rules.snort.sid_base": 2000000,
                                                  "rules.snort.classtype": "misc-activity",
                                                  "rules.reference": "https://adapttest.invalid/ref"})
        self.assertEqual(len(rules), 2 * len(PE_NAMES))
        for r in rules:
            line = SN.rule_line(r.content)
            self.assertEqual(SN.check_rule(line, r.extra["version"]), (True, "ok"))
            self.assertIn("reference:url,adapttest.invalid/ref; classtype:misc-activity;", line)
            self.assertEqual(r.extra["classtype"], "misc-activity")
            self.assertEqual(r.extra["sid"], SN.sid_for(r.name, 2000000))
            self.assertTrue(2000000 <= r.extra["sid"] < 2000000 + SN.SID_SPAN)
            self.assertNotIn("https://", line)

    def test_invalid_classtype_falls_back_to_default(self):
        rep, gen, rules = self.pe_rules(settings={"rules.snort.classtype": "bad class!"})
        self.assertTrue(rules)
        for r in rules:
            self.assertIn(f"classtype:{SN.DEFAULT_CLASSTYPE};", r.content)
            self.assertNotIn("bad class", r.content)

    # --------------------------------------------------------------- options
    def test_rule_kinds_option(self):
        rep, gen, rules = self.pe_rules(options={"rule_kinds": ["dns"]})
        self.assertEqual(sorted({r.name for r in rules}), ["dns:adapttest.invalid", "dns:www.adapttest.invalid"])
        rep, gen, rules = self.pe_rules(options={"rule_kinds": ["tls_sni", "ip", "not_a_kind"]})
        self.assertEqual(sorted({r.extra["kind"] for r in rules}), ["ip", "tls_sni"])

    def test_payload_rules_can_be_disabled(self):
        rep, gen, rules = self.pe_rules(options={"include_payload_rules": False})
        self.assertFalse([r for r in rules if r.extra["kind"] == "payload"])
        self.assertEqual(len(by_version(rules, 2)), len(PE_NAMES) - 1)

    def test_max_rules_per_kind(self):
        rep, gen, rules = self.pe_rules(options={"max_rules_per_kind": 1})
        for version in (2, 3):
            kinds = [r.extra["kind"] for r in by_version(rules, version)]
            self.assertEqual(len(kinds), len(set(kinds)), kinds)
            self.assertIn("dns", kinds)

    def test_priority_by_verdict(self):
        rep, gen, rules = self.script_rules()
        self.assertEqual([r.name for r in by_version(rules, 2)], SCRIPT_NAMES)
        for r in rules:
            self.assertEqual(r.extra["priority"], 2)
            self.assertIn("classtype:trojan-activity; priority:2; metadata:", r.content)
            self.assertEqual(SN.check_rule(SN.rule_line(r.content), r.extra["version"]), (True, "ok"))
        for verdict, priority in (("clean", 4), ("benign", 4), ("unknown", 3), ("suspicious", 2)):
            with self.subTest(verdict=verdict):
                rep, gen, rules = self.pe_rules(verdict=verdict)
                self.assertEqual({r.extra.get("priority") for r in rules}, {priority})
                self.assertTrue(all(f"; priority:{priority}; " in r.content for r in rules))
        rep, gen, rules = self.script_rules(options={"priority_by_verdict": False})
        self.assertTrue(rules)
        self.assertFalse([r for r in rules if "priority" in r.extra or "priority:" in r.content])

    def test_non_standard_http_port(self):
        rep = F.build_pe_report(self.tmp)
        for request in rep.network.http:
            if request.host == F.DOMAIN:
                request.dst_port = 8081
        gen, ctx, rules = self.run_gen(SnortRuleGenerator, rep)
        for version in (2, 3):
            with self.subTest(version=version):
                for name in ("http_host:adapttest.invalid", "http_uri:adapttest.invalid/gate.php"):
                    self.assertIn("-> $EXTERNAL_NET 8081 (", self.line(rules, version, name))
                for name in ("http_host:www.adapttest.invalid", "http_uri:www.adapttest.invalid/submit.php"):
                    self.assertIn("-> $EXTERNAL_NET $HTTP_PORTS (", self.line(rules, version, name))
                self.assertIn("-> $EXTERNAL_NET [80,8081] (",
                              self.line(rules, version, "http_user_agent:ADAPTTest-Agent/1.0"))
                self.assertEqual(SN.check_rules_text(gen.render_file(by_version(rules, version)), version), [])

    def test_ioc_fallback_for_static_only_reports(self):
        rep, gen, rules = self.script_rules()
        self.assertEqual(rep.warnings, [])
        for version in (2, 3):
            self.assertEqual([r.name for r in by_version(rules, version)], SCRIPT_NAMES)
        uri = self.line(rules, 2, "http_uri:adapttest.invalid/stage2.ps1")
        self.assertIn('content:"/stage2.ps1"; http_uri;', uri)
        rep, gen, rules = self.script_rules(options={"ioc_fallback": False})
        self.assertEqual(rules, [])

    def test_observed_traffic_disables_ioc_fallback(self):
        # IOCs that were never seen on the wire do not produce rules when traffic was observed
        rep = F.build_pe_report(self.tmp)
        rep.iocs.append(F.IOC(type="domain", value="adaptiocsonly.invalid", sources=["static:strings"],
                              confidence="high"))
        gen, ctx, rules = self.run_gen(SnortRuleGenerator, rep)
        self.assertEqual([r.name for r in by_version(rules, 3)], PE_NAMES)


# ------------------------------------------------------------------ checker
class SnortCheckerTests(F.RulesTestCase):

    MALFORMED = [
        # (rule line, {version: message})
        (H + 'content:"abc"; sid:1000001; rev:1;)', "missing required option 'msg'"),
        (H + 'msg:"x"; content:"abc"; sid:1000001;)', "missing required option 'rev'"),
        (H + 'msg:"x"; content:"abc"; rev:1;)', "missing required option 'sid'"),
        (H + 'msg:"x"; content:"a;bc"; sid:1000001; rev:1;)', "unescaped ';' in content"),
        (H + 'msg:"x"; content:"a\\bc"; sid:1000001; rev:1;)', "invalid escape '\\b' in content"),
        (H + 'msg:"x"; content:"a|0D"; sid:1000001; rev:1;)', "unterminated '|' hex block in content"),
        (H + 'msg:"x"; content:"|0G|"; sid:1000001; rev:1;)', "invalid character 'G' in a content hex block"),
        (H + 'msg:"x"; content:"|0D 0|"; sid:1000001; rev:1;)',
         "invalid hex block in content (odd number of / no hex digits)"),
        (H + 'msg:"x"; content:""; sid:1000001; rev:1;)', "empty content string"),
        (H + 'msg:"x"; content:"abc"; sid:abc; rev:1;)', "sid must be a positive integer"),
        (H + 'msg:"x"; content:"abc"; sid:1000001; rev:1)', "option 'rev:1' is not terminated with ';'"),
        ('alert tcp $HOME_NET any -> $EXTERNAL_NET 99999 (msg:"x"; content:"abc"; sid:1000001; rev:1;)',
         "invalid dst port '99999'"),
        ('alert tcp $HOME_NET any => $EXTERNAL_NET 80 (msg:"x"; content:"abc"; sid:1000001; rev:1;)',
         "invalid direction '=>' (expected -> or <>)"),
        (H + 'msg:"x"; content:"abc"; sid:1000001; rev:1;',
         "malformed rule header or unbalanced parentheses (expected 'action proto src sport -> dst dport (options)')"),
    ]

    def test_malformed_rules_are_rejected(self):
        for line, message in self.MALFORMED:
            for version in (2, 3):
                with self.subTest(line=line, version=version):
                    self.assertEqual(SN.check_rule(line, version), (False, message))

    def test_unbalanced_quotes(self):
        line = H + 'msg:"x; content:"abc"; sid:1000001; rev:1;)'
        for version in (2, 3):
            ok, message = SN.check_rule(line, version)
            self.assertFalse(ok)
            self.assertIn("unbalanced quotes", message)

    def test_version_specific_messages(self):
        for version, label in ((2, "2.9"), (3, "3")):
            with self.subTest(version=version):
                self.assertEqual(
                    SN.check_rule(H + 'msg:"x"; frobnicate:1; content:"abc"; sid:1000001; rev:1;)', version),
                    (False, f"unknown Snort {label} rule option 'frobnicate'"))
                self.assertEqual(SN.check_rule(GOOD.replace("alert ", "alertx ", 1), version),
                                 (False, f"invalid action 'alertx' for Snort {label}"))
                self.assertEqual(SN.check_rule(GOOD.replace(" tcp ", " tcpx ", 1), version),
                                 (False, f"invalid protocol 'tcpx' for Snort {label}"))

    def test_snort3_service_rule_header(self):
        line = 'alert http (msg:"x"; http_uri; content:"/gate.php",fast_pattern; sid:1000001; rev:1;)'
        self.assertEqual(SN.check_rule(line, 3), (True, "ok"))
        self.assertEqual(SN.check_rule(line, 2), (
            False, "malformed rule header for Snort 2.9 (expected 'action proto src sport -> dst dport')"))

    def test_content_modifier_syntax_per_version(self):
        separate = H + 'msg:"x"; content:"abc"; nocase; sid:1000001; rev:1;)'
        inline = H + 'msg:"x"; content:"abc",nocase; sid:1000001; rev:1;)'
        self.assertEqual(SN.check_rule(separate, 2), (True, "ok"))
        self.assertEqual(SN.check_rule(inline, 3), (True, "ok"))
        self.assertEqual(SN.check_rule(separate, 3), (
            False, "Snort 3 content modifiers belong inside the content option (content:\"...\",nocase) - "
                   "'nocase;' is Snort 2.9 syntax"))
        self.assertEqual(SN.check_rule(inline, 2), (
            False, 'Snort 2.9 content modifiers must be separate options (content:"..."; nocase;)'))
        service = H + 'msg:"x"; content:"abc"; service:http; sid:1000001; rev:1;)'
        self.assertEqual(SN.check_rule(service, 3), (True, "ok"))
        self.assertEqual(SN.check_rule(service, 2), (
            False, "the service option is Snort 3 syntax (Snort 2.9 uses metadata:service)"))

    def test_accepted_rules(self):
        for line in (GOOD,
                     H + 'msg:"x"; content:"a\\\\bc"; sid:1000001; rev:1;)',     # escaped backslash
                     H + 'msg:"x"; content:"a:bc"; sid:1000001; rev:1;)',
                     H + 'msg:"x"; content:"a|3B|b|22 5C|c"; sid:1000001; rev:1;)'):
            for version in (2, 3):
                with self.subTest(line=line, version=version):
                    self.assertEqual(SN.check_rule(line, version), (True, "ok"))

    def test_rules_text_checks(self):
        dup = (H + 'msg:"a"; content:"abc"; sid:1000001; rev:1;)\n'
               + H + 'msg:"b"; content:"abd"; sid:1000001; rev:1;)\n')
        for version in (2, 3):
            with self.subTest(version=version):
                self.assertEqual(SN.check_rules_text(dup, version),
                                 ["line 2: duplicate sid 1000001 (first used on line 1)"])
                self.assertEqual(SN.check_rules_text("# comment\n\n" + GOOD + "\n", version), [])
                self.assertEqual(SN.check_rules_text("# comment\n" + H + 'msg:"a"; content:"abc"; rev:1;)\n',
                                                     version),
                                 ["line 2: missing required option 'sid'"])
                self.assertEqual(SN.check_rules_text("", version), [])

    def test_render_file_moves_colliding_sids(self):
        gen = SnortRuleGenerator(F.make_config(self.tmp))
        line1 = 'alert tcp $HOME_NET any -> $EXTERNAL_NET 80 (msg:"ADAPTTest one"; content:"one1"; sid:1000001; rev:1;)'
        line2 = 'alert tcp $HOME_NET any -> $EXTERNAL_NET 80 (msg:"ADAPTTest two"; content:"two2"; sid:1000001; rev:1;)'
        rules = [GeneratedRule("snort3", "payload:one", line1), GeneratedRule("snort3", "payload:two", line2),
                 GeneratedRule("snort3", "payload:one", line1)]
        text = gen.render_file(rules, "# hdr")
        self.assertEqual(text, "# hdr\n\n" + line1 + "\n" + line2.replace("sid:1000001", "sid:1000002") + "\n")
        self.assertEqual(SN.check_rules_text(text, 3), [])

    def test_rule_line_skips_comments(self):
        content = "# JA3 0123 comment\n" + GOOD
        self.assertEqual(SN.rule_line(content), GOOD)
        self.assertEqual(SN.rule_line("# only a comment"), "")


# ------------------------------------------------------------------ helpers
class SnortHelperTests(unittest.TestCase):

    def test_snort_content(self):
        self.assertEqual(SN.snort_content("caf\u00e9"), "caf|C3 A9|")
        self.assertEqual(SN.snort_content("plain text"), "plain text")
        self.assertEqual(SN.snort_content("a\x00b"), "a|00|b")
        self.assertEqual(SN.snort_content('a;b"c\\d|e:f'), "a|3B|b|22|c|5C|d|7C|e|3A|f")
        self.assertEqual(SN.snort_content(b"\r\n"), "|0D 0A|")
        line = H + f'msg:"x"; content:"{SN.snort_content(chr(34) + ";|:" + chr(92))}"; sid:1000001; rev:1;)'
        self.assertEqual(SN.check_rule(line, 2), (True, "ok"))

    def test_dns_labels(self):
        self.assertEqual(SN.encode_dns_labels(F.DOMAIN), "|09|adapttest|07|invalid|00|")
        self.assertEqual(SN.encode_dns_labels("WWW.AdaptTest.Invalid."), "|03|www|09|adapttest|07|invalid|00|")
        for bad in ("", "a..b", "x" * 64 + ".com"):
            with self.subTest(domain=bad):
                with self.assertRaises(ValueError) as caught:
                    SN.encode_dns_labels(bad)
                self.assertIn(f"invalid domain name {bad!r}", str(caught.exception))

    def test_sni_content(self):
        self.assertEqual(SN.sni_content(F.DOMAIN), "|00 00 11|adapttest.invalid")
        self.assertEqual(SN.sni_content("WWW.ADAPTTEST.INVALID"), "|00 00 15|www.adapttest.invalid")
        with self.assertRaises(ValueError) as caught:
            SN.sni_content("")
        self.assertEqual(str(caught.exception), "invalid server name ''")

    def test_parse_versions(self):
        for value in (None, "", "weird", "both", "Both", "2,3"):
            self.assertEqual(SN.parse_versions(value), (2, 3), value)
        for value in (2, "2", "2.9", "Snort 2", "snort2"):
            self.assertEqual(SN.parse_versions(value), (2,), value)
        for value in (3, "3", "snort3", "Snort 3"):
            self.assertEqual(SN.parse_versions(value), (3,), value)

    def test_rule_msg(self):
        self.assertEqual(SN.rule_msg("stem", "dns", 'bad"value;here'), "ADAPT stem dns bad_value_here")
        long_msg = SN.rule_msg("stem", "dns", "x" * 300)
        self.assertEqual(len(long_msg), 120)
        self.assertTrue(long_msg.endswith("..."))
        self.assertEqual(SN.rule_msg("stem", "http_uri", "GET  a\tb"), "ADAPT stem http_uri GET a_b")

    def test_printable_payload(self):
        self.assertEqual(SN.printable_payload(F.BEACON), (0, b"ADAPTTEST-BEACON v1 id=42"))
        self.assertEqual(SN.printable_payload(b"  ADAPTTEST-BEACON"), (2, b"ADAPTTEST-BEACON"))
        self.assertIsNone(SN.printable_payload(b"\x00\x01ab12"))
        self.assertIsNone(SN.printable_payload(b"aaaaaaaaaaaa"))              # < 4 distinct characters
        data = b"x" * 10 + b"ABCDEFGHIJ" * 10
        self.assertEqual(SN.printable_payload(data), (0, data[:64]))
        self.assertIsNone(SN.printable_payload(b""))

    def test_port_expressions(self):
        self.assertEqual(SN.port_expr([8443]), "8443")
        self.assertEqual(SN.port_expr([8443, 8081]), "[8081,8443]")
        self.assertEqual(SN.port_expr([]), "any")
        self.assertEqual(SN.port_expr(range(1, 20)), "any")                  # too many ports
        self.assertEqual(SN.port_expr(["x", 70000, 8081]), "8081")
        self.assertEqual(SN.http_port_expr([80, 8080]), "$HTTP_PORTS")
        self.assertEqual(SN.http_port_expr([]), "$HTTP_PORTS")
        self.assertEqual(SN.http_port_expr([80, 8081]), "[80,8081]")

    def test_sid_for(self):
        expected = BASE + zlib.crc32(b"dns:x") % SN.SID_SPAN
        used: dict[int, str] = {}
        self.assertEqual(SN.sid_for("dns:x", BASE, used), expected)
        self.assertEqual(expected, 1303677)
        self.assertEqual(used, {expected: "dns:x"})
        self.assertEqual(SN.sid_for("dns:x", BASE, used), expected)            # same name -> same SID
        self.assertEqual(SN.sid_for("dns:x", BASE), expected)                  # without bookkeeping
        taken = {expected: "dns:other"}
        self.assertEqual(SN.sid_for("dns:x", BASE, taken), expected + 1)        # linear probing
        self.assertEqual(taken[expected + 1], "dns:x")
        last = BASE + SN.SID_SPAN - 1                                          # probing wraps inside the range
        with mock.patch.object(SN, "zlib", types.SimpleNamespace(crc32=lambda data: SN.SID_SPAN - 1)):
            self.assertEqual(SN.sid_for("a:b", BASE, {last: "c:d"}), BASE)

    def test_constants(self):
        self.assertEqual(SN.KINDS, ("dns", "http_host", "http_uri", "http_user_agent", "tls_sni", "ip", "payload"))
        self.assertEqual(SN.DEFAULT_CLASSTYPE, "trojan-activity")
        self.assertEqual(SN.VERSION_LABELS, {2: "2.9", 3: "3"})
        self.assertEqual(SN.SID_SPAN, 899999)


if __name__ == "__main__":
    unittest.main()
