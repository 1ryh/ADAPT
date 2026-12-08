"""Shared helpers for the static plugin tests (temporary copies and analysis contexts).

Every file the tests create lives in ``%TEMP%\\adapt_static_*`` and carries
``ADAPTTest_static`` in its name.
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any, Optional

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from adapt.core import filetypes  # noqa: E402
from adapt.core.config import Config  # noqa: E402
from adapt.core.context import AnalysisContext, AnalysisOptions  # noqa: E402
from adapt.core.environment import EnvironmentInfo  # noqa: E402
from adapt.core.models import AnalysisReport, Sample  # noqa: E402
from adapt.core.tools import ToolLocator  # noqa: E402
from adapt.core.utils import hash_file  # noqa: E402

WINDIR = Path(os.environ.get("SystemRoot", r"C:\Windows"))
SYSTEM32 = WINDIR / "System32"
SYSWOW64 = WINDIR / "SysWOW64"
FRAMEWORK64 = WINDIR / "Microsoft.NET" / "Framework64" / "v4.0.30319"
FIXTURES = Path(__file__).resolve().parent / "fixtures"
PREFIX = "ADAPTTest_static_"


class TempArea:
    """A private ``%TEMP%\\adapt_static_<tag>_*`` folder."""

    def __init__(self, tag: str):
        self.path = Path(tempfile.mkdtemp(prefix=f"adapt_static_{tag}_"))

    def cleanup(self) -> None:
        shutil.rmtree(self.path, ignore_errors=True)

    def copy(self, src: str | Path, name: Optional[str] = None) -> Path:
        dst = self.path / (name or (PREFIX + Path(src).name))
        shutil.copyfile(src, dst)
        return dst

    def write(self, name: str, content: bytes | str, encoding: str = "utf-8") -> Path:
        if not name.startswith(PREFIX):
            name = PREFIX + name
        dst = self.path / name
        if isinstance(content, str):
            content = content.encode(encoding)
        dst.write_bytes(content)
        return dst

    def subdir(self, name: str) -> Path:
        path = self.path / name
        path.mkdir(parents=True, exist_ok=True)
        return path


def make_config(tmp: Path, overrides: Optional[dict[str, Any]] = None) -> Config:
    cfg = Config(user_file=Path(tmp) / "ADAPTTest_static_none.yaml")
    for key, value in (overrides or {}).items():
        cfg.set(key, value)
    return cfg


_counter = [0]


def make_ctx(sample_path: str | Path, tmp: Path, overrides: Optional[dict[str, Any]] = None) -> AnalysisContext:
    """Analysis context for ``sample_path`` the same way the pipeline builds it."""
    p = Path(sample_path)
    with open(p, "rb") as fh:
        head = fh.read(65536)
    ftype = filetypes.identify(p, head)
    hashes = hash_file(p, ("md5", "sha1", "sha256"))
    sample = Sample(path=str(p.resolve()), name=p.name, size=p.stat().st_size, md5=hashes.get("md5", ""),
                    sha1=hashes.get("sha1", ""), sha256=hashes.get("sha256", ""), file_type=ftype.description,
                    category=ftype.category, extension=p.suffix.lower(), mime=ftype.mime)
    report = AnalysisReport(sample=sample)
    cfg = make_config(tmp, overrides)
    _counter[0] += 1
    out = Path(tmp) / f"out{_counter[0]}"
    ctx = AnalysisContext(report=report, config=cfg, options=AnalysisOptions(dynamic=False), output_dir=out,
                          environment=EnvironmentInfo(), tools=ToolLocator(cfg))
    ctx.shared["file_head"] = head
    ctx.shared["filetype"] = ftype
    return ctx


def run_plugin(cls, ctx: AnalysisContext):
    plugin = cls(ctx.config)
    plugin.run(ctx)
    return plugin


def find_dotnet_assembly() -> Optional[Path]:
    """A small managed assembly shipped with the .NET Framework."""
    for name in ("Accessibility.dll", "CustomMarshalers.dll", "System.Runtime.dll", "Microsoft.CSharp.dll",
                 "System.Xml.Linq.dll", "System.Data.SqlXml.dll", "System.Configuration.dll"):
        p = FRAMEWORK64 / name
        if p.is_file():
            return p
    for p in sorted(FRAMEWORK64.glob("*.dll")):
        if p.stat().st_size < 2_000_000 and not p.name.lower().startswith(("mscor", "clr", "msvcr", "ucrt")):
            with open(p, "rb") as fh:
                head = fh.read(4096)
            info = filetypes.identify(p, head)
            if info.is_dotnet:
                return p
    return None
