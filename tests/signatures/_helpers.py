"""Shared fixtures for the ``signatures`` tests: temp dirs, config, contexts and synthetic reports.

Nothing here touches the real system: reports are built in memory with the ``AnalysisReport.add_*``
helpers, temporary files live in ``%TEMP%\\adapt_signatures_*`` and are removed by ``tearDown``.
"""

from __future__ import annotations

import base64
import logging
import shutil
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from adapt.core.config import Config  # noqa: E402
from adapt.core.context import AnalysisContext, AnalysisOptions  # noqa: E402
from adapt.core.environment import EnvironmentInfo  # noqa: E402
from adapt.core.models import (AnalysisReport, CommandEvent, DnsRecord, FileEvent, ProcessInfo,  # noqa: E402
                               RegistryEvent, Sample)
from adapt.core.tools import ToolLocator  # noqa: E402
from adapt.plugins.signatures import builtin_signatures as B  # noqa: E402
from adapt.plugins.signatures import yaml_signatures as Y  # noqa: E402

logging.getLogger("adapt").setLevel(logging.CRITICAL)

TMP_PREFIX = "adapt_signatures_"
SAMPLE_NAME = "ADAPTTest_signatures.exe"
STAGING_DIR = r"C:\Users\analyst\AppData\Local\Temp\ADAPT_Staging\0001"
STAGED = STAGING_DIR + "\\" + SAMPLE_NAME
BUNDLED_DIR = ROOT / "adapt" / "resources" / "signatures"
PACK_PREFIX = {"persistence": "PERS", "execution": "EXEC", "defense_evasion": "DEF", "discovery": "DISC",
               "credential_access": "CRED", "collection": "COLL", "c2_exfil": "C2", "impact": "IMP"}

BUILTIN_CLASSES = sorted((obj for obj in vars(B).values()
                          if isinstance(obj, type) and issubclass(obj, B._BuiltinSignature) and obj.name),
                         key=lambda c: (c.order, c.name))
ALL_CLASSES = [Y.YamlSignatures] + BUILTIN_CLASSES
MY_PLUGINS = {c.name for c in ALL_CLASSES}


def make_tmp() -> Path:
    return Path(tempfile.mkdtemp(prefix=TMP_PREFIX))


def make_config(tmp: Path) -> Config:
    """Bundled defaults only (the user file does not exist and is never saved)."""
    return Config(user_file=Path(tmp) / "ADAPTTest_signatures_config.yaml")


def make_report(name: str = SAMPLE_NAME, staged: str = "") -> AnalysisReport:
    rep = AnalysisReport(sample=Sample(path=rf"C:\samples\{name}", name=name))
    rep.sample.staged_path = staged
    return rep


def make_ctx(report: AnalysisReport, config: Config, tmp: Path) -> AnalysisContext:
    return AnalysisContext(report=report, config=config, options=AnalysisOptions(dynamic=False),
                           output_dir=Path(tmp) / "out", environment=EnvironmentInfo(), tools=ToolLocator(config))


def add_root(report: AnalysisReport, image: str = STAGED, command_line: str = "", pid: int = 4000) -> ProcessInfo:
    return report.add_process(ProcessInfo(pid=pid, ppid=900, image=image, command_line=command_line or f'"{image}"',
                                          in_tree=True, is_root=True))


def add_proc(report: AnalysisReport, pid: int, ppid: int, image: str, command_line: str = "", **kw) -> ProcessInfo:
    kw.setdefault("in_tree", True)
    return report.add_process(ProcessInfo(pid=pid, ppid=ppid, image=image, command_line=command_line, **kw))


def add_cmd(report: AnalysisReport, command: str, pid: int = 0, kind: str = "process", decoded: str = "") -> CommandEvent:
    return report.add_command(CommandEvent(kind=kind, command=command, pid=pid, decoded=decoded))


def add_reg(report: AnalysisReport, key: str, value_name: str = "", data: str = "", action: str = "value_set",
            **kw) -> RegistryEvent:
    return report.add_registry(RegistryEvent(action=action, key=key, value_name=value_name, data=data, **kw))


def add_file(report: AnalysisReport, path: str, action: str = "created", **kw) -> FileEvent:
    return report.add_file(FileEvent(action=action, path=path, **kw))


def add_dns(report: AnalysisReport, query: str, rcode: str = "NOERROR", **kw) -> DnsRecord:
    return report.add_dns(DnsRecord(query=query, rcode=rcode, **kw))


def encoded_ps(script: str = "Write-Output 'ADAPTTest_signatures'") -> str:
    return base64.b64encode(script.encode("utf-16-le")).decode("ascii")


def evaluate(ctx: AnalysisContext, classes=None) -> list:
    """Findings of the given signature classes (default: every plugin of this area)."""
    findings = []
    for cls in classes if classes is not None else ALL_CLASSES:
        findings.extend(cls(ctx.config).evaluate(ctx))
    return findings


def by_id(findings) -> dict:
    return {f.id: f for f in findings}


def is_mine(finding) -> bool:
    source = getattr(finding, "source", "") or ""
    return source.startswith("yaml:") or source in MY_PLUGINS


def patch_signature_dirs(*dirs):
    """Make :func:`adapt.core.paths.signature_dirs` return ``dirs`` (patched where it is looked up)."""
    return mock.patch("adapt.core.paths.signature_dirs", return_value=[Path(d) for d in dirs])


class SignatureTestCase(unittest.TestCase):
    """Temp dir + config per test; clears the YAML parse cache around every test."""

    maxDiff = None

    def setUp(self) -> None:
        Y.clear_cache()
        self.tmp = make_tmp()
        self.cfg = make_config(self.tmp)

    def tearDown(self) -> None:
        Y.clear_cache()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def ctx(self, report: AnalysisReport) -> AnalysisContext:
        return make_ctx(report, self.cfg, self.tmp)

    def write(self, rel: str, text: str) -> Path:
        path = self.tmp / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text).lstrip("\n"), encoding="utf-8")
        return path

    def run_yaml(self, report: AnalysisReport, yaml_text: str = "", dirs=None, name: str = "ADAPTTest_sigs.yaml",
                 shared: dict | None = None):
        """Write ``yaml_text`` into a temp signature dir and evaluate ``yaml_signatures`` only."""
        if dirs is None:
            self.write("sigdir/" + name, yaml_text)
            dirs = [self.tmp / "sigdir"]
        ctx = self.ctx(report)
        ctx.shared.update(shared or {})
        with patch_signature_dirs(*dirs):
            findings = Y.YamlSignatures(self.cfg).evaluate(ctx)
        return by_id(findings), ctx

    def assertEvidenceSafe(self, finding) -> None:
        self.assertIsInstance(finding.evidence, list)
        self.assertLessEqual(len(finding.evidence), 10, finding.evidence)
        for item in finding.evidence:
            self.assertIsInstance(item, str)
            self.assertLessEqual(len(item), 200, item)
