"""Shared fixtures for the ``reports`` area tests.

Builds synthetic reports with XSS payloads in every user-controlled field and
an HTML inspector that flags any markup that was not produced by the templates.
"""

from __future__ import annotations

import logging
import re
import shutil
import sys
import tempfile
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
for _p in (str(ROOT), str(HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from adapt.core.config import Config  # noqa: E402
from adapt.core.context import AnalysisContext, AnalysisOptions  # noqa: E402
from adapt.core.environment import EnvironmentInfo  # noqa: E402
from adapt.core.models import (IOC, AnalysisReport, Artifact, CommandEvent, Connection, DnsRecord,  # noqa: E402
                               FileEvent, Finding, GeneratedRule, HttpRequest, PluginStatus, ProcessInfo,
                               RegistryEvent, Sample, TlsSession)
from adapt.core.tools import ToolLocator  # noqa: E402

logging.getLogger("adapt").setLevel(logging.CRITICAL)

TEMP_PREFIX = "adapt_reports_test_"

XSS_SCRIPT = "</pre><script>alert(1)</script>"
XSS_IMG = '"><img src=x onerror=alert(1)>'
XSS_SVG = "<svg/onload=alert(2)>"
XSS_JS = "javascript:alert(3)"
XSS_ATTR = "' onmouseover='alert(4)' x='"
XSS_STYLE = "</style><script>alert(5)</script>"
XSS_TEXTAREA = "</textarea><script>alert(6)</script>"
XSS_COMMENT = "--><script>alert(7)</script><!--"
XSS_TEMPLATE = "{{ 7*7 }}{% if true %}SSTI{% endif %}"
XSS_ALL = XSS_SCRIPT + XSS_IMG + XSS_SVG + XSS_ATTR + XSS_STYLE + XSS_TEXTAREA + XSS_COMMENT

#: raw markup that must never appear unescaped in generated HTML
FORBIDDEN_RAW = ["<script>alert", "<img src=x", "<svg/onload", "onerror=alert(1)>", "<textarea>", "</textarea>",
                 "onmouseover='alert"]

SHA256 = "a" * 63 + "1"
SHA1 = "b" * 39 + "2"
MD5 = "c" * 31 + "3"

_CONFIG: Config | None = None


def config() -> Config:
    """Default + user configuration (read only - tests only change values in memory, never save)."""
    global _CONFIG
    if _CONFIG is None:
        _CONFIG = Config()
    cfg = _CONFIG.copy()
    for name in ("html_report", "csv_iocs", "json_report"):
        cfg.set_plugin_enabled(name, True)
    cfg.set("general.theme", "dark")
    return cfg


def temp_dir(tag: str = "") -> Path:
    return Path(tempfile.mkdtemp(prefix=TEMP_PREFIX + tag))


def cleanup(*paths) -> None:
    for p in paths:
        if p and Path(p).exists() and Path(p).name.startswith(TEMP_PREFIX):
            shutil.rmtree(p, ignore_errors=True)


def make_ctx(report: AnalysisReport, output_dir: Path, cfg: Config | None = None) -> AnalysisContext:
    cfg = cfg or config()
    return AnalysisContext(report=report, config=cfg, options=AnalysisOptions(dynamic=False),
                           output_dir=output_dir, environment=EnvironmentInfo(), tools=ToolLocator(cfg))


def _touch(path: Path, data: bytes = b"ADAPTTest_reports") -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return str(path)


def empty_report() -> AnalysisReport:
    return AnalysisReport(sample=Sample(path="", name=""))


def xss_report(out_dir: Path, name_suffix: str = "", sha256: str = SHA256) -> AnalysisReport:
    """A report with injected markup in every user-controlled field; link targets are created in out_dir."""
    shot = _touch(out_dir / "artifacts" / "screenshots" / "shot_1.png", b"\x89PNG\r\n\x1a\n")
    pcap = _touch(out_dir / "artifacts" / "network" / "capture.pcapng")
    dropped = _touch(out_dir / "artifacts" / "dropped" / "ADAPTTest_drop.bin")
    _touch(out_dir / "artifacts" / "memory" / "dump_1234.dmp")
    _touch(out_dir / "artifacts" / "ghidra" / "decompiled" / "FUN_00401000.c")
    rules_file = _touch(out_dir / "rules" / "sample.yar", b"rule ADAPTTest_rule { condition: true }")
    _touch(out_dir / "artifacts" / "logs" / "adapt.log")

    sample = Sample(path=r"C:\Samples\ADAPTTest" + XSS_SCRIPT, name="ADAPTTest_reports" + name_suffix + XSS_IMG + ".exe",
                    size=12345, md5=MD5, sha1=SHA1, sha256=sha256, file_type="PE32 " + XSS_SVG,
                    category="pe_exe", extension=".exe", mime="application/x-dosexec")
    rep = AnalysisReport(sample=sample)
    rep.meta = {
        "analysis_id": "ADAPTTest" + XSS_ATTR, "tool": "ADAPT", "tool_version": "test",
        "started": "2026-12-07T10:00:00+00:00", "finished": "2026-12-07T10:01:30+00:00", "duration_seconds": 90,
        "host": {"hostname": "HOST" + XSS_IMG, "username": "user" + XSS_SCRIPT, "is_vm": False, "is_admin": False,
                 "os_name": "Windows", "os_version": "11", "architecture": "AMD64", "vm_indicators": [XSS_SVG]},
        "options": {"static": True, "dynamic": False, "timeout": 60, "arguments": XSS_SCRIPT,
                    "rule_types": ["yara", XSS_IMG]},
    }
    rep.static = {
        "fileinfo": {"size": 12345, "entropy": 6.1, "file_type": "PE32 " + XSS_SCRIPT, "overlay": {"size": 0}},
        "hashes": {"md5": MD5, "sha1": SHA1, "sha256": sha256, "ssdeep": "96:ADAPTTest" + XSS_IMG,
                   "crc32": "deadbeef"},
        "pe": {"machine": "I386", "imphash": "f" * 32, "compile_timestamp": "2026-01-01T00:00:00",
               "sections": [{"name": ".text" + XSS_IMG, "virtual_address": 4096, "raw_size": 512, "entropy": 6.2,
                             "suspicious": False},
                            {"name": "UPX0", "entropy": 7.9, "suspicious": True, "flags": ["W", "X", XSS_SVG]}],
               "imports": {"kernel32.dll": ["CreateProcessW", XSS_SCRIPT], "evil" + XSS_IMG: ["x"]},
               "resources": [{"type": "RT_RCDATA", "name": XSS_SVG, "size": 10, "embedded_pe": True}],
               "version_info": {"CompanyName": XSS_SCRIPT, "OriginalFilename": "ADAPTTest.exe"},
               "pdb_path": r"C:\build\ADAPTTest" + XSS_IMG + ".pdb"},
        "strings": {"total": 3, "interesting": {"urls": ["http://evil.example/" + XSS_SCRIPT],
                                                 "base64_decoded": [{"encoded": "PHNjcmlwdD4=",
                                                                     "decoded": XSS_SCRIPT}]},
                    "rule_candidates": [{"value": XSS_IMG, "encoding": "ascii", "offset": 16, "score": 9,
                                         "reason": XSS_SVG}]},
        "script": {"language": "powershell", "decoded_layers": [{"method": "base64",
                                                                  "content": XSS_SCRIPT + "\nWrite-Host 2"}]},
        "yara_scan": {"rules_loaded": 2, "matches": [{"rule": "ADAPTTest_" + XSS_IMG, "namespace": "default",
                                                      "tags": [XSS_SVG], "meta": {"author": XSS_SCRIPT},
                                                      "strings": [{"identifier": "$a", "offset": 0,
                                                                   "data": XSS_SCRIPT}]}]},
        "ghidra": {"function_count": 1,
                   "functions": [{"name": "FUN_00401000", "address": "0x401000", "size": 20,
                                  "suspicious_apis": [XSS_IMG]}],
                   "decompiled": [{"function": "FUN_00401000", "address": "0x401000",
                                   "path": str(out_dir / "artifacts" / "ghidra" / "decompiled" / "FUN_00401000.c")}],
                   "byte_patterns": [{"function": "FUN_00401000", "pattern": "55 8B EC ?? ?? 6A 00",
                                      "reason": XSS_SCRIPT}]},
        "capa": {"rules": {XSS_IMG: {"namespace": XSS_SCRIPT}}},
        "new_plugin" + XSS_SCRIPT: {"value": XSS_IMG, "nested": [{"a": XSS_SVG}]},
        "zz_future_plugin": [XSS_TEXTAREA, 1, None, {"deep": {"deeper": XSS_COMMENT}}],
    }
    rep.dynamic = {
        "execution": {"method": "direct", "command_line": "sample.exe " + XSS_SCRIPT, "root_pid": 1234,
                      "launch_time": 1000.0, "end_time": 1060.0, "launch_time_iso": "2026-12-07T10:00:00",
                      "exit_reason": XSS_IMG},
        "process_tracker": {"other_processes_started": [{"pid": 77, "name": "bg" + XSS_IMG, "noise": True}]},
        "network": {"backend": "pktmon", "interface": "eth" + XSS_IMG, "pcap": pcap, "packets": 10,
                    "errors": [XSS_SCRIPT]},
        "handles": {"mutexes": [{"pid": 1234, "process": "sample.exe", "name": "ADAPTTest_Mutex" + XSS_IMG}]},
        "memory": {"dumps": [{"pid": 1234, "path": str(out_dir / "artifacts" / "memory" / "dump_1234.dmp"),
                              "has_mz": True}]},
        "api_trace": {"engine": "frida", "calls": [{"t": 1.0, "pid": 1234, "api": "CreateFileW" + XSS_IMG,
                                                    "args": [XSS_SCRIPT], "ret": 0}],
                      "summary": {XSS_SVG: 3}},
        "dyn" + XSS_IMG: {"value": XSS_SCRIPT},
    }
    rep.processes = [
        ProcessInfo(pid=1234, ppid=1, name="sample.exe", image=r"C:\Temp\sample.exe",
                    command_line="sample.exe " + XSS_SCRIPT, is_root=True, start_time="2026-12-07T10:00:00"),
        ProcessInfo(pid=2000, ppid=1234, name="cmd" + XSS_IMG, image=r"C:\Windows\System32\cmd.exe",
                    command_line='cmd.exe /c "' + XSS_IMG + '"', user="u" + XSS_SVG, start_time="2026-12-07T10:00:01"),
        ProcessInfo(pid=3000, ppid=2000, name="powershell.exe", command_line=XSS_TEXTAREA, exit_code=0),
    ]
    rep.commands = [CommandEvent(kind="process", command="cmd.exe /c echo " + XSS_SCRIPT, interpreter="cmd.exe",
                                 decoded=XSS_TEXTAREA + XSS_IMG, pid=2000, tags=[XSS_SVG], source="tracker")]
    rep.registry = [
        RegistryEvent(action="value_set", key=r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                      value_name="ADAPTTestSample" + XSS_SVG, data=XSS_IMG, old_data=XSS_SCRIPT, pid=1234,
                      process="sample.exe", attributed=True),
        RegistryEvent(action="value_set", key=r"HKLM\SYSTEM\bam\State\noise" + XSS_IMG, data="x", noise=True),
    ]
    rep.files = [
        FileEvent(action="created", path=r"C:\Users\u\AppData\Local\Temp\ADAPTTest_" + XSS_IMG, size=10, sha256=SHA256,
                  dropped_copy=dropped, attributed=True),
        FileEvent(action="modified", path=r"C:\Windows\Prefetch\NOISE" + XSS_SCRIPT, noise=True),
    ]
    rep.network.dns = [DnsRecord(query="evil.example", answers=["93.184.216.34", XSS_IMG], process=XSS_SCRIPT),
                       DnsRecord(query="www.microsoft.com", whitelisted=True)]
    rep.network.http = [HttpRequest(method="GET", host="evil.example", uri="/" + XSS_IMG,
                                    url="http://evil.example/" + XSS_SCRIPT, user_agent="ADAPTTest-Agent " + XSS_IMG,
                                    headers={"X-Test": XSS_SCRIPT}, body_preview=XSS_TEXTAREA)]
    rep.network.tls = [TlsSession(sni="evil.example" + XSS_IMG, dst_ip="93.184.216.34", cert_subject=XSS_SCRIPT)]
    rep.network.connections = [Connection(protocol="tcp", dst_ip="93.184.216.34", dst_port=443,
                                          domain="evil" + XSS_IMG, payload_preview=XSS_SCRIPT)]
    rep.network.pcap_path = pcap
    rep.iocs = [
        IOC(type="url", value="http://evil.example/" + XSS_SCRIPT, sources=["dynamic:http"], confidence="high"),
        IOC(type="domain", value="evil.example", sources=["dynamic:dns", "static:strings"]),
        IOC(type="ip", value="93.184.216.34", sources=["dynamic:connections"]),
        IOC(type="ip", value="2001:db8::1", sources=["static:strings"], confidence="low"),
        IOC(type="email", value="bad@evil.example", sources=["static:strings"]),
        IOC(type="registry_key", value=r"HKCU\Software\ADAPTTest\it's", sources=["dynamic:registry"]),
        IOC(type="mutex", value="ADAPTTest_Mutex" + XSS_IMG, sources=["dynamic:handles"], context=XSS_SCRIPT),
        IOC(type="file_path", value=r"C:\Temp\ADAPTTest's\drop.exe", sources=["dynamic:files"]),
        IOC(type="user_agent", value="ADAPTTest-Agent/1.0 'q' \\ " + XSS_IMG, sources=["dynamic:http"]),
        IOC(type="sha256", value=SHA256, sources=["static"]),
        IOC(type="md5", value=MD5, sources=["static"]),
        IOC(type="sha1", value=SHA1, sources=["static"]),
        IOC(type="domain", value="microsoft.com", sources=["dynamic:dns"], whitelisted=True),
        IOC(type="command", value="=cmd|' /C calc'!A0", sources=["dynamic:commands"]),
        IOC(type="pipe", value=r"\\.\pipe\ADAPTTest", sources=["dynamic:handles"]),
    ]
    rep.findings = [
        Finding(id="xss_finding", name="Persistence " + XSS_IMG, description=XSS_SCRIPT, severity=8,
                category="persistence", mitre=["T1547.001", XSS_JS, "TA0003"], evidence=[XSS_SCRIPT, XSS_IMG],
                source=XSS_SVG),
        Finding(id="cmd", name="Command shell", severity=3, category="execution", mitre=["T1059"]),
        Finding(id="info", name="Informational", severity=1),
    ]
    rep.rules = [
        GeneratedRule(rule_type="yara", name="ADAPTTest_rule" + XSS_IMG,
                      content='rule ADAPTTest_rule { strings: $a = "' + XSS_SCRIPT + '" condition: $a }',
                      description=XSS_SVG, based_on=[XSS_IMG], validated=True),
        GeneratedRule(rule_type="sigma", name="sigma" + XSS_SCRIPT, content="title: " + XSS_STYLE, validated=False,
                      validation_message=XSS_IMG),
        GeneratedRule(rule_type="snort3", name="snort", content="alert tcp any any -> any any (msg:\"" + XSS_IMG + "\";)",
                      extra={"sid": XSS_SCRIPT}),
    ]
    rep.artifacts = [
        Artifact(kind="pcap", path=pcap, description="capture"),
        Artifact(kind="screenshot", path=shot, description="shot " + XSS_IMG),
        Artifact(kind="rules", path=rules_file),
        Artifact(kind="dropped_file", path=dropped, description=XSS_SCRIPT, size=17),
        Artifact(kind="other", path=XSS_JS, description="must not become a link"),
        Artifact(kind="other", path=r"C:\Windows\System32\notepad.exe", description="outside the report folder"),
        Artifact(kind="log", path=r"..\..\escape" + XSS_IMG + ".txt", description="path traversal"),
    ]
    rep.timeline = [
        {"timestamp": "2026-12-07T10:00:01+00:00", "type": "process", "description": XSS_SCRIPT, "pid": 1234,
         "detail_x": XSS_IMG},
        {"timestamp": "not a time", "type": XSS_IMG, "description": "background", "noise": True},
    ]
    rep.plugin_status = {
        "pe": PluginStatus(name="pe", category="static", status="ok", duration=0.5),
        "bad": PluginStatus(name="bad" + XSS_IMG, category="static", status="error" + XSS_SCRIPT, message=XSS_SCRIPT),
    }
    rep.errors = [{"plugin": "bad" + XSS_IMG, "message": XSS_SCRIPT, "details": "Traceback\n" + XSS_TEXTAREA}]
    rep.warnings = ["Warning " + XSS_IMG, XSS_TEMPLATE]
    rep.score = 87
    rep.verdict = "malicious"
    return rep


# --------------------------------------------------------------------------
# HTML inspection
# --------------------------------------------------------------------------

ALLOWED_TAGS = {"html", "head", "meta", "title", "style", "body", "div", "aside", "nav", "a", "span", "small",
                "label", "input", "button", "main", "header", "h1", "h2", "h3", "section", "footer", "script",
                "table", "thead", "tbody", "tr", "th", "td", "ul", "li", "p", "code", "pre", "strong", "em",
                "details", "summary", "br", "figure", "figcaption", "img"}
_SCHEME = re.compile(r"^\s*[a-zA-Z][a-zA-Z0-9+.-]*:")


class Inspector(HTMLParser):
    """Collects everything security-relevant from a generated page."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.problems: list[str] = []
        self.scripts: list[dict] = []
        self.hrefs: list[str] = []
        self.srcs: list[str] = []
        self.ids: list[str] = []
        self.csp = ""
        self.tags: dict[str, int] = {}
        self.pre_texts: list[str] = []
        self.classes: list[str] = []
        self._pre_depth = 0
        self._pre_buf: list[str] = []

    def handle_starttag(self, tag, attrs):
        self.tags[tag] = self.tags.get(tag, 0) + 1
        if tag not in ALLOWED_TAGS:
            self.problems.append(f"unexpected tag <{tag}>")
        d = dict(attrs)
        for name, value in attrs:
            if name.startswith("on"):
                self.problems.append(f"event handler attribute {name} on <{tag}>")
            if name in ("href", "src", "action", "formaction", "srcdoc", "xlink:href") and value is not None:
                if re.match(r"^\s*(javascript|vbscript|data):", value, re.I):
                    self.problems.append(f"dangerous URL in {name}: {value!r}")
        if tag == "script":
            self.scripts.append(d)
        if tag == "a" and d.get("href") is not None:
            self.hrefs.append(d["href"])
        if tag == "img":
            self.srcs.append(d.get("src") or "")
        if d.get("id"):
            self.ids.append(d["id"])
        if d.get("class"):
            self.classes.append(d["class"])
        if tag == "meta" and (d.get("http-equiv") or "").lower() == "content-security-policy":
            self.csp = d.get("content") or ""
        if tag == "pre":
            self._pre_depth += 1
            self._pre_buf = []

    def handle_endtag(self, tag):
        if tag == "pre" and self._pre_depth:
            self._pre_depth -= 1
            self.pre_texts.append("".join(self._pre_buf))

    def handle_data(self, data):
        if self._pre_depth:
            self._pre_buf.append(data)


def inspect_html(text: str) -> Inspector:
    ins = Inspector()
    ins.feed(text)
    ins.close()
    return ins


def link_problems(ins: Inspector, base_dir: Path, check_exists_prefixes=("artifacts/", "rules/")) -> list[str]:
    """Every link must be an in-page anchor, an ATT&CK URL or a relative path inside ``base_dir``."""
    problems = []
    base = base_dir.resolve()
    for href in ins.hrefs + ins.srcs:
        if href.startswith("#"):
            continue
        if href.startswith("https://attack.mitre.org/"):
            continue
        if _SCHEME.match(href) or href.startswith(("/", "\\")):
            problems.append(f"non-relative link {href!r}")
            continue
        target = (base / unquote(href)).resolve()
        try:
            target.relative_to(base)
        except ValueError:
            problems.append(f"link escapes the report folder: {href!r}")
            continue
        if href.startswith(check_exists_prefixes) and not target.exists():
            problems.append(f"broken link {href!r}")
    return problems
