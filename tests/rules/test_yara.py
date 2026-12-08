"""Tests for the YARA rule generator (adapt/plugins/rules/yara_rules.py).

Run:  .\\.venv\\Scripts\\python.exe -m unittest tests.rules.test_yara -v
      .\\.venv\\Scripts\\python.exe tests\\run_all.py rules -v
"""

from __future__ import annotations

import base64
import re
import shutil
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.rules import _rules_fixtures as F  # noqa: E402
from adapt.core.models import AnalysisReport, Sample  # noqa: E402
from adapt.plugins.rules import yara_rules as YR  # noqa: E402
from adapt.plugins.rules.yara_rules import YaraRuleGenerator  # noqa: E402

try:
    import yara  # type: ignore
except Exception:  # pragma: no cover - optional dependency
    yara = None
try:
    import pefile  # type: ignore
except Exception:  # pragma: no cover - optional dependency
    pefile = None

WHOAMI = Path(r"C:\Windows\System32\whoami.exe")
DROP_AGNOSTIC = r"\AppData\Roaming\ADAPTTest_rules_drop.exe"
CFG_AGNOSTIC = r"\AppData\Roaming\ADAPTTest\cfg.dat"


# ----------------------------------------------------------------- helpers
def of_kind(testcase: unittest.TestCase, rules: list, kind: str):
    found = [r for r in rules if (r.extra or {}).get("kind") == kind]
    testcase.assertEqual(len(found), 1, f"expected one {kind} rule in {[r.name for r in rules]}")
    return found[0]


def string_line(group: str, literal: str) -> str:
    """Regex for one rendered string definition ``$<group><n> = <literal>``."""
    return r"(?m)^\s+\$" + group + r"\d+ = " + re.escape(literal) + r"$"


def string_count(text: str, group: str) -> int:
    return len(re.findall(r"(?m)^\s+\$" + group + r"\d+ = ", text))


def meta_of(text: str) -> dict[str, str]:
    """``meta:`` section of a rule as ``{key: rendered value}`` (insertion ordered)."""
    section = text.split("meta:", 1)[1]
    section = re.split(r"(?m)^\s+(?:strings|condition):", section, maxsplit=1)[0]
    return dict(re.findall(r"(?m)^\s+([A-Za-z_]\w*) = (.+?)\s*$", section))


def probe_rule(literal: str, imports: tuple = ()) -> str:
    head = "".join(f'import "{m}"\n' for m in imports)
    return head + "rule adapt_test_probe\n{\n    strings:\n        $a = " + literal + "\n    condition:\n        $a\n}\n"


# ----------------------------------------------------------------- generator
@unittest.skipIf(yara is None, "yara-python is not installed")
class YaraGeneratorTests(F.RulesTestCase):

    def pe_rules(self, settings=None, options=None):
        rep = F.build_pe_report(self.tmp)
        gen, ctx, rules = self.run_gen(YaraRuleGenerator, rep, settings, options)
        return rep, gen, rules

    def test_rule_set_for_pe_report(self):
        rep, gen, rules = self.pe_rules()
        sha = rep.sample.sha256
        dsha = F.sha256_bytes(F.dropped_bytes())
        self.assertCountEqual([r.name for r in rules], [
            f"ADAPT_ADAPTTest_rules_sample_{sha[:8]}",
            f"ADAPT_mem_ADAPTTest_rules_sample_{sha[:8]}",
            f"ADAPT_drop_ADAPTTest_rules_sample_{sha[:8]}_{dsha[:8]}",
        ])
        for rule in rules:
            self.assertEqual(rule.rule_type, "yara")
            self.assertEqual(rule.extra["sha256"], sha)
            self.assertTrue(rule.based_on, rule.name)
            self.assertTrue(rule.description)
            self.assertNoMarkers(rule.content)
        self.assertEqual([w for w in rep.warnings if "yara_rules" in str(w)], [])
        # the whole file compiles
        yara.compile(source=gen.render_file(rules, header="// ADAPTTest header"))

    def test_main_rule_strings(self):
        rep, gen, rules = self.pe_rules()
        main = of_kind(self, rules, "main")
        text = main.content
        self.assertEqual(main.name, "ADAPT_ADAPTTest_rules_sample_" + rep.sample.sha256[:8])
        self.assertTrue(text.startswith(f"rule {main.name} : ADAPT malicious\n"), text[:120])
        expected = [
            ("s", YR.quote_text(F.URL) + " ascii wide nocase"),
            ("s", YR.quote_text(F.MUTEX) + " ascii wide"),
            ("s", YR.quote_text(F.USER_AGENT) + " ascii wide"),
            ("s", YR.quote_text(F.PDB) + " ascii"),
            ("s", YR.quote_text(F.MARKER_ASCII) + " ascii"),
            ("s", YR.quote_text(F.MARKER_WIDE) + " wide"),
            ("s", YR.hex_string(F.CTRL_STRING.encode("latin-1"))),
            ("code", "{ " + F.CODE_PATTERN + " }"),
        ]
        for group, literal in expected:
            self.assertRegex(text, string_line(group, literal))
        self.assertEqual(string_count(text, "s"), 7)
        self.assertEqual(string_count(text, "code"), 1)
        # escaping as it appears in the rule text
        self.assertIn('"C:\\\\ADAPTTest\\\\say \\"hi\\"\\\\x.pdb" ascii', text)
        self.assertIn("{ 41 44 41 50 54 54 65 73 74 01 63 74 6C 02 6D 61 72 6B 65 72 21 }", text)
        # whitelisted, common, absent and rejected values are not used
        for absent in ("GetProcAddress", "This program cannot be run in DOS mode", F.WHITELISTED_DOMAIN,
                       F.ABSENT_STRING, "pe.imphash", "$code2", "AA|BB", "import "):
            self.assertNotIn(absent, text)

    def test_main_rule_condition_and_meta(self):
        rep, gen, rules = self.pe_rules()
        main = of_kind(self, rules, "main")
        text = main.content
        self.assertIn("uint16(0) == 0x5A4D and filesize < 65KB and", text)
        self.assertRegex(text, r"\(\s*4 of \(\$s\*\) or\s+any of \(\$code\*\)\s*\)")
        meta = meta_of(text)
        self.assertEqual(list(meta), ["author", "date", "description", "hash", "reference", "tlp", "verdict",
                                      "score", "mitre", "generator"])
        self.assertEqual(meta["author"], '"ADAPT automated analysis"')
        self.assertRegex(meta["date"], r'^"\d{4}-\d{2}-\d{2}"$')
        self.assertTrue(meta["description"].startswith(
            '"ADAPT: PE file ADAPTTest_rules_sample.exe (malicious, score 85)'), meta["description"])
        self.assertEqual(meta["hash"], f'"{rep.sample.sha256}"')
        self.assertEqual(meta["reference"], '""')
        self.assertEqual(meta["tlp"], '"TLP:CLEAR"')
        self.assertEqual(meta["verdict"], '"malicious"')
        self.assertEqual(meta["score"], "85")
        self.assertEqual(meta["mitre"], '"T1071.001, T1547.001"')
        self.assertEqual(meta["generator"], '"ADAPT"')
        self.assertIs(main.validated, True)
        self.assertIn("compiles and matches the sample", main.validation_message)
        self.assertEqual(main.extra.get("imports"), [])

    def test_main_rule_matching(self):
        rep, gen, rules = self.pe_rules()
        main = of_kind(self, rules, "main")
        compiled = yara.compile(source=gen.render_file([main]))
        self.assertTrue(compiled.match(rep.sample.path))
        mz = b"MZ" + b"\x00" * 62
        four = (mz + F.URL.encode() + b"\x00" + F.USER_AGENT.encode() + b"\x00" + F.MARKER_ASCII.encode()
                + b"\x00" + F.MUTEX.encode("utf-16-le") + b"\x00\x00")
        three = mz + F.URL.encode() + b"\x00" + F.USER_AGENT.encode() + b"\x00" + F.MARKER_ASCII.encode()
        self.assertTrue(compiled.match(data=four))
        self.assertTrue(compiled.match(data=four.replace(F.URL.encode(), F.URL.upper().encode())))  # nocase
        self.assertFalse(compiled.match(data=three))
        self.assertTrue(compiled.match(data=b"MZ" + b"\x00" * 30 + F.CODE_BYTES))   # code pattern alone
        self.assertFalse(compiled.match(data=b"ZM" + four[2:]))                     # no MZ header
        self.assertFalse(compiled.match(data=four + b"\x00" * 70000))              # too large
        self.assertFalse(compiled.match(data=F.dropped_bytes()))
        self.assertFalse(compiled.match(data=b"MZ" + b"\x00" * 600))

    def test_memory_rule(self):
        rep, gen, rules = self.pe_rules()
        mem = of_kind(self, rules, "memory")
        text = mem.content
        self.assertEqual(mem.name, "ADAPT_mem_ADAPTTest_rules_sample_" + rep.sample.sha256[:8])
        self.assertTrue(text.startswith(f"rule {mem.name} : ADAPT malicious memory\n"), text[:120])
        for literal in (YR.quote_text(F.MEMORY_URL) + " ascii wide nocase",
                        YR.quote_text(F.MUTEX) + " ascii wide",
                        YR.quote_text(F.MEMORY_STRING) + " ascii wide",
                        YR.quote_text(CFG_AGNOSTIC) + " ascii wide"):
            self.assertRegex(text, string_line("m", literal))
        self.assertEqual(string_count(text, "m"), 4)
        self.assertRegex(text, r"(?m)^\s+2 of \(\$m\*\)\s*$")
        self.assertNotIn("uint16", text)
        self.assertNotIn("rulesuser", text)
        self.assertEqual(meta_of(text)["scope"], '"memory"')
        self.assertIs(mem.validated, True)
        self.assertIn("compiles", mem.validation_message)
        compiled = yara.compile(source=gen.render_file([mem]))
        blob = (b"\x00" * 16 + F.MEMORY_STRING.encode("utf-16-le") + b"\x00\x00"
                + F.MEMORY_URL.upper().encode() + b"\x00")
        self.assertTrue(compiled.match(data=blob))
        self.assertFalse(compiled.match(data=b"\x00" * 16 + F.MEMORY_STRING.encode()))

    def test_dropped_file_rule(self):
        rep, gen, rules = self.pe_rules()
        drop = of_kind(self, rules, "dropped")
        dsha = F.sha256_bytes(F.dropped_bytes())
        self.assertEqual(drop.name, f"ADAPT_drop_ADAPTTest_rules_sample_{rep.sample.sha256[:8]}_{dsha[:8]}")
        self.assertTrue(drop.content.startswith(f"rule {drop.name} : ADAPT malicious dropped\n"))
        self.assertIn(f'filesize == {len(F.dropped_bytes())} and hash.sha256(0, filesize) == "{dsha}"',
                      drop.content)
        self.assertEqual(drop.extra["imports"], ["hash"])
        self.assertEqual(drop.extra["dropped_sha256"], dsha)
        meta = meta_of(drop.content)
        self.assertEqual(meta["hash"], f'"{dsha}"')
        self.assertEqual(meta["sample"], f'"{rep.sample.sha256}"')
        self.assertEqual(meta["path"], YR.meta_value(DROP_AGNOSTIC))
        self.assertIs(drop.validated, True)
        source = gen.render_file([drop])
        self.assertTrue(source.startswith('import "hash"\n'))
        compiled = yara.compile(source=source)
        self.assertTrue(compiled.match(data=F.dropped_bytes()))
        self.assertFalse(compiled.match(data=F.dropped_bytes() + b"x"))
        self.assertFalse(compiled.match(data=F.dropped_bytes()[:-1] + b"y"))

    def test_script_rule(self):
        rep = F.build_script_report(self.tmp)
        gen, ctx, rules = self.run_gen(YaraRuleGenerator, rep)
        self.assertEqual(len(rules), 1, [r.name for r in rules])
        main = rules[0]
        text = main.content
        self.assertEqual(main.name, "ADAPT_ADAPTTest_rules_script_" + rep.sample.sha256[:8])
        self.assertTrue(text.startswith(f"rule {main.name} : ADAPT suspicious\n"))
        self.assertRegex(text, string_line("s", YR.quote_text(F.SCRIPT_MARKER) + " ascii nocase"))
        self.assertRegex(text, string_line("b", YR.quote_text(F.SCRIPT_DECODED) + " ascii wide base64"))
        self.assertNotIn("uint16", text)
        self.assertRegex(text, r"filesize < \d+KB and\s+\(\s*any of \(\$s\*\) or\s+any of \(\$b\*\)\s*\)")
        self.assertEqual(meta_of(text)["mitre"], '"T1059.001, T1105"')
        self.assertIs(main.validated, True)
        self.assertNoMarkers(text)
        compiled = yara.compile(source=gen.render_file(rules))
        self.assertTrue(compiled.match(rep.sample.path))
        wide_b64 = base64.b64encode(F.SCRIPT_DECODED.encode("utf-16-le"))
        ascii_b64 = base64.b64encode(F.SCRIPT_DECODED.encode("ascii"))
        self.assertTrue(compiled.match(data=b"$x = '" + wide_b64 + b"'\r\n"))
        self.assertTrue(compiled.match(data=b"$x = '" + ascii_b64 + b"'\r\n"))
        self.assertTrue(compiled.match(data=F.SCRIPT_MARKER.upper().encode()))
        self.assertFalse(compiled.match(data=b"Write-Output 'hello world'\r\n"))

    def test_combined_file_for_several_samples(self):
        reports = [F.build_pe_report(self.tmp),
                   F.build_pe_report(self.tmp, "ADAPTTest_rules_sample2.exe", "B"),
                   F.build_script_report(self.tmp)]
        combined, gen = [], None
        for rep in reports:
            gen, ctx, rules = self.run_gen(YaraRuleGenerator, rep)
            combined += rules
        names = [r.name for r in combined]
        self.assertEqual(len(names), len(set(names)), names)
        self.assertEqual(len(combined), 7)
        source = gen.render_file(combined, header="// Combined ADAPTTest rules")
        self.assertTrue(source.startswith("// Combined ADAPTTest rules\n"))
        self.assertEqual(source.count('import "hash"'), 1)
        self.assertTrue(source.endswith("}\n"))
        compiled = yara.compile(source=source)
        for rep in reports:
            matched = {m.rule for m in compiled.match(rep.sample.path)}
            self.assertIn(f"ADAPT_{Path(rep.sample.name).stem}_{rep.sample.sha256[:8]}", matched)

    # ------------------------------------------------------------ settings
    def test_validation_can_be_disabled(self):
        rep, gen, rules = self.pe_rules(settings={"rules.yara.validate": False})
        self.assertEqual(len(rules), 3)
        for rule in rules:
            self.assertIsNone(rule.validated)
            self.assertIn("disabled", rule.validation_message)
        yara.compile(source=gen.render_file(rules))

    def test_max_strings(self):
        rep, gen, rules = self.pe_rules(settings={"rules.yara.max_strings": 2})
        main = of_kind(self, rules, "main")
        self.assertGreaterEqual(string_count(main.content, "s"), 1)
        self.assertLessEqual(string_count(main.content, "s"), 2)
        self.assertTrue(yara.compile(source=gen.render_file([main])).match(rep.sample.path))

    def test_min_string_length(self):
        rep, gen, rules = self.pe_rules(settings={"rules.yara.min_string_length": 30})
        main = of_kind(self, rules, "main")
        self.assertNotIn(YR.quote_text(F.MUTEX), main.content)        # 21 characters
        self.assertNotIn(YR.quote_text(F.USER_AGENT), main.content)   # 19 characters
        self.assertIn(YR.quote_text(F.MARKER_ASCII), main.content)    # 34 characters
        self.assertIn(YR.quote_text(F.URL), main.content)             # 33 characters

    def test_author_reference_tlp(self):
        rep, gen, rules = self.pe_rules(settings={"rules.author": "ADAPTTest Author",
                                                  "rules.reference": "https://adapttest.invalid/ref",
                                                  "rules.tlp": "TLP:AMBER"})
        self.assertEqual(len(rules), 3)
        for rule in rules:
            meta = meta_of(rule.content)
            self.assertEqual(meta["author"], '"ADAPTTest Author"')
            self.assertEqual(meta["reference"], '"https://adapttest.invalid/ref"')
            self.assertEqual(meta["tlp"], '"TLP:AMBER"')

    def test_optional_rule_kinds_can_be_disabled(self):
        rep, gen, rules = self.pe_rules(options={"include_memory_rule": False, "include_dropped_files": False})
        self.assertEqual([r.extra["kind"] for r in rules], ["main"])

    @unittest.skipUnless(WHOAMI.is_file() and pefile is not None, "needs whoami.exe and pefile")
    def test_imphash_clause_only_when_it_matches_the_sample(self):
        copy = self.tmp / "ADAPTTest_rules_imphash.exe"
        shutil.copyfile(WHOAMI, copy)          # copied only, never executed
        pe = pefile.PE(str(copy), fast_load=False)
        try:
            imphash = pe.get_imphash()
            count = sum(len(entry.imports) for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []))
        finally:
            pe.close()
        data = copy.read_bytes()
        sha = F.sha256_bytes(data)

        def report(value: str) -> AnalysisReport:
            rep = AnalysisReport(sample=Sample(path=str(copy), name=copy.name, size=len(data), sha256=sha,
                                               category="pe_exe", extension=".exe"))
            rep.verdict = "malicious"
            rep.score = 80
            rep.static["pe"] = {"imphash": value, "import_count": count, "is_dotnet": False}
            return rep

        gen, ctx, rules = self.run_gen(YaraRuleGenerator, report(imphash))
        main = of_kind(self, rules, "main")
        self.assertIn(f'pe.imphash() == "{imphash}"', main.content)
        self.assertIn("uint16(0) == 0x5A4D", main.content)
        self.assertEqual(main.extra["imports"], ["pe"])
        self.assertIs(main.validated, True)
        source = gen.render_file(rules)
        self.assertIn('import "pe"', source)
        self.assertTrue(yara.compile(source=source).match(str(copy)))

        gen, ctx, rules = self.run_gen(YaraRuleGenerator, report(F.FAKE_IMPHASH))
        main = of_kind(self, rules, "main")
        self.assertNotIn("pe.imphash", main.content)
        self.assertIn(f'hash.sha256(0, filesize) == "{sha}"', main.content)
        self.assertEqual(main.extra["imports"], ["hash"])
        self.assertTrue(yara.compile(source=gen.render_file(rules)).match(str(copy)))

    def test_empty_report_gives_exact_hash_rule(self):
        rep = F.build_empty_report(self.tmp)
        gen, ctx, rules = self.run_gen(YaraRuleGenerator, rep)
        self.assertEqual([r.name for r in rules], ["ADAPT_ADAPTTest_rules_empty_" + rep.sample.sha256[:8]])
        rule = rules[0]
        self.assertNotIn("strings:", rule.content)
        self.assertIn(f"filesize == {rep.sample.size}", rule.content)
        self.assertIn(f'hash.sha256(0, filesize) == "{rep.sample.sha256}"', rule.content)
        self.assertEqual(rule.extra["imports"], ["hash"])
        self.assertNoMarkers(rule.content)
        compiled = yara.compile(source=gen.render_file(rules))
        self.assertTrue(compiled.match(rep.sample.path))
        self.assertFalse(compiled.match(data=b"ADAPTTest other file"))

    def test_rules_that_do_not_compile_are_dropped(self):
        rep = F.build_pe_report(self.tmp)
        with mock.patch.object(YR, "compile_source", return_value=(None, "simulated compile failure")):
            gen, ctx, rules = self.run_gen(YaraRuleGenerator, rep)
        self.assertEqual(rules, [])
        self.assertTrue(any("does not compile" in str(w) for w in rep.warnings), rep.warnings)


# ----------------------------------------------------------------- helpers
class YaraHelperTests(unittest.TestCase):

    def test_quote_text(self):
        self.assertEqual(YR.quote_text("abc"), '"abc"')
        self.assertEqual(YR.quote_text('a"b\\c\td\r\ne'), r'"a\"b\\c\td\r\ne"')
        self.assertEqual(YR.quote_text("\u00e9"), r'"\xe9"')
        self.assertEqual(YR.quote_text(""), '""')

    def test_hex_string(self):
        self.assertEqual(YR.hex_string(b"AB"), "{ 41 42 }")
        self.assertEqual(YR.hex_string(b"A", b"A\x00"), "{ ( 41 | 41 00 ) }")
        self.assertEqual(YR.hex_string(b"AB", b"AB"), "{ 41 42 }")
        self.assertEqual(YR.hex_string(), "")
        self.assertEqual(YR.hex_string(b""), "")

    def test_string_literal(self):
        sl = YR.string_literal
        self.assertEqual(sl("abc def"), '"abc def" ascii')
        self.assertEqual(sl("abc def", ("wide", "ascii"), nocase=True, fullword=True),
                         '"abc def" ascii wide nocase fullword')
        self.assertEqual(sl("abc def", ("wide",)), '"abc def" wide')
        self.assertEqual(sl("abcdef", ("ascii", "wide"), nocase=True, base64=True), '"abcdef" ascii wide base64')
        self.assertEqual(sl("ab", base64=True), "")
        self.assertEqual(sl("A\x01B"), "{ 41 01 42 }")
        self.assertEqual(sl("A\x01B", ("wide",)), "{ 41 00 01 00 42 00 }")
        self.assertEqual(sl("A\x01B", ("ascii", "wide")), "{ ( 41 01 42 | 41 00 01 00 42 00 ) }")
        self.assertEqual(sl("A\x01B", base64=True), "")
        self.assertEqual(sl("caf\u00e9"), "{ 63 61 66 C3 A9 }")
        self.assertEqual(sl("caf\u00e9", ("wide",)), "{ 63 00 61 00 66 00 E9 00 }")
        self.assertEqual(sl("tab\there"), r'"tab\there" ascii')
        self.assertEqual(sl("   "), "")
        self.assertEqual(sl(""), "")
        self.assertEqual(sl(None), "")
        self.assertEqual(sl("abcdef", ("bogus",)), '"abcdef" ascii')
        self.assertEqual(sl("x" * 300), '"' + "x" * 128 + '" ascii')
        self.assertEqual(sl("x" * 300, max_length=20), '"' + "x" * 20 + '" ascii')

    @unittest.skipIf(yara is None, "yara-python is not installed")
    def test_literals_compile_and_match(self):
        cases = [
            (YR.string_literal(F.PDB), F.PDB.encode()),
            (YR.string_literal(F.CTRL_STRING), F.CTRL_STRING.encode("latin-1")),
            (YR.string_literal("ADAPTTest wide \u00e9t\u00e9", ("wide",)), "ADAPTTest wide \u00e9t\u00e9".encode("utf-16-le")),
            (YR.string_literal('tab\t"quote"\\back', ("ascii", "wide")), 'tab\t"quote"\\back'.encode("utf-16-le")),
            (YR.string_literal(F.MARKER_ASCII, ("ascii",), nocase=True), F.MARKER_ASCII.upper().encode()),
            (YR.string_literal(F.SCRIPT_DECODED, ("ascii", "wide"), base64=True),
             base64.b64encode(F.SCRIPT_DECODED.encode("utf-16-le"))),
        ]
        for literal, data in cases:
            with self.subTest(literal=literal):
                self.assertTrue(literal)
                compiled = yara.compile(source=probe_rule(literal))
                self.assertTrue(compiled.match(data=b"\x00prefix\x00" + data + b"\x00suffix"))
                self.assertFalse(compiled.match(data=b"\x00unrelated ADAPTTest data\x00"))

    def test_normalize_hex_pattern_accepts(self):
        nh = YR.normalize_hex_pattern
        code = F.CODE_PATTERN
        self.assertEqual(nh(code), code)
        self.assertEqual(nh("{ " + code.lower() + " }"), code)
        self.assertEqual(nh("558bec83ec??535657 8b7d0833f6"), code)
        self.assertEqual(nh("?? ?? " + code + " ?? [2]"), code)
        self.assertEqual(nh("55 8B EC [0] 83 EC ?? 53 56 57 8B 7D 08 33 F6"), code)
        self.assertEqual(nh("55 8B EC 83 EC [2-4] 53 56 57 8B 7D 08 33 F6"),
                         "55 8B EC 83 EC [2-4] 53 56 57 8B 7D 08 33 F6")
        self.assertEqual(nh("55 8B EC 83 EC [2-2] 53 56 57 8B 7D 08 33 F6"),
                         "55 8B EC 83 EC [2] 53 56 57 8B 7D 08 33 F6")
        self.assertEqual(nh("5? 8B EC 83 EC 53 56 57 8B 7D 08 33 F6"), "8B EC 83 EC 53 56 57 8B 7D 08 33 F6")
        short = "55 8B EC 83 EC 53 56 57"
        self.assertEqual(nh(short), "")
        self.assertEqual(nh(short, min_bytes=8), short)
        long_pattern = " ".join(f"{i:02X}" for i in range(1, 121))
        self.assertEqual(nh(long_pattern), " ".join(f"{i:02X}" for i in range(1, 97)))

    def test_normalize_hex_pattern_rejects(self):
        nh = YR.normalize_hex_pattern
        for bad in ("(AA|BB) CC DD EE FF 00 11 22 33 44 55",
                    "55 8B EC",
                    "55 8B EC 83 EC [40] 53 56 57 8B 7D 08 33 F6",
                    "55 8B EC 83 EC [2] [3] 53 56 57 8B 7D 08 33 F6",
                    "55 8B EC 83 EC 0 53 56 57 8B 7D 08 33 F6",
                    "00 00 00 00 00 00 00 41 42 43 44 45",
                    "41 42 43 41 42 43 41 42 43 41 42 43",
                    "55 8B EC 83 EC ~00 53 56 57 8B 7D 08 33 F6",
                    "55 8B EC 83 EC [-] 53 56 57 8B 7D 08 33 F6",
                    "55 8B EC 83 EC [2-] 53 56 57 8B 7D 08 33 F6",
                    "", None, "zz"):
            with self.subTest(pattern=bad):
                self.assertEqual(nh(bad), "")

    def test_meta_value(self):
        mv = YR.meta_value
        self.assertEqual(mv(True), "true")
        self.assertEqual(mv(False), "false")
        self.assertEqual(mv(85), "85")
        self.assertEqual(mv(None), '""')
        self.assertEqual(mv('a"b\\c'), r'"a\"b\\c"')
        self.assertEqual(mv("a\x00\x01b\nc"), '"a b c"')
        self.assertEqual(mv("x" * 600), '"' + "x" * 512 + '"')

    @unittest.skipIf(yara is None, "yara-python is not installed")
    def test_compile_source(self):
        rules, error = YR.compile_source(
            'rule t { condition: hash.md5(0, filesize) == "900150983cd24fb0d6963f7d28e17f72" }',
            ["hash", "adapt_no_such_module"])
        self.assertIsNotNone(rules, error)
        self.assertEqual(error, "")
        self.assertTrue(rules.match(data=b"abc"))
        self.assertFalse(rules.match(data=b"abd"))
        rules, error = YR.compile_source("rule broken { condition: }")
        self.assertIsNone(rules)
        self.assertTrue(error)

    @unittest.skipIf(yara is None, "yara-python is not installed")
    def test_valid_and_matching_strings(self):
        tmp = F.make_tmp()
        self.addCleanup(F.remove_tmp, tmp)
        path = tmp / "ADAPTTest_rules_strings.bin"
        path.write_bytes(F.sample_bytes())
        good = YR.YString("s", YR.string_literal(F.MARKER_ASCII), F.MARKER_ASCII, "test")
        bad = YR.YString("s", "{ 4G }", "bad", "test")
        absent = YR.YString("s", YR.string_literal(F.ABSENT_STRING), F.ABSENT_STRING, "test")
        valid = YR.valid_strings([good, bad, absent])
        self.assertEqual(valid, [good, absent])
        self.assertEqual(YR.matching_strings(valid, path), {0})
        self.assertIsNone(YR.matching_strings([], path))
        self.assertEqual(YR.valid_strings([]), [])


if __name__ == "__main__":
    unittest.main()
