"""Shared fixtures for the ``post`` area tests (synthetic reports / contexts, fake whitelist + tracker)."""

from __future__ import annotations

import logging
import shutil
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
for _p in (str(ROOT), str(HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from adapt.core.config import Config  # noqa: E402
from adapt.core.context import AnalysisContext, AnalysisOptions  # noqa: E402
from adapt.core.environment import EnvironmentInfo  # noqa: E402
from adapt.core.models import AnalysisReport, Sample  # noqa: E402
from adapt.core.tools import ToolLocator  # noqa: E402
from adapt.core.utils import domain_matches  # noqa: E402

logging.getLogger("adapt").setLevel(logging.CRITICAL)

TEMP_PREFIX = "adapt_post_test_"
_CONFIG: Config | None = None


def config() -> Config:
    global _CONFIG
    if _CONFIG is None:
        _CONFIG = Config()
    return _CONFIG


class FakeWhitelist:
    """Minimal stand-in for adapt.core.whitelist.Whitelist (substring / domain-suffix matching)."""

    def __init__(self, domains=(), ips=(), urls=(), processes=(), registry=(), files=()):
        self.domains = list(domains)
        self.ips = set(ips)
        self.urls = list(urls)
        self.processes = {p.lower() for p in processes}
        self.registry = [r.lower() for r in registry]
        self.files = [f.lower() for f in files]

    def domain(self, value: str) -> bool:
        return bool(value) and domain_matches(value, self.domains)

    def ip(self, value: str) -> bool:
        return value in self.ips

    def url(self, value: str) -> bool:
        return any(u.lower() in (value or "").lower() for u in self.urls)

    def process(self, value: str) -> bool:
        name = (value or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()
        return bool(name) and name in self.processes

    def registry_noise(self, value: str) -> bool:
        return any(r in (value or "").lower() for r in self.registry)

    def file_noise(self, value: str) -> bool:
        return any(f in (value or "").lower() for f in self.files)


class FakeTracker:
    def __init__(self, pids):
        self._pids = set(pids)

    def tree_pids(self):
        return set(self._pids)


def make_ctx(name: str = "ADAPTTest_post.exe", category: str = "pe_exe", whitelist=None, tracker=None,
             sample_path: str | None = None, **sample_fields) -> AnalysisContext:
    """Synthetic context with its own temporary output folder (``%TEMP%\\adapt_post_test_*``)."""
    tmp = Path(tempfile.mkdtemp(prefix=TEMP_PREFIX))
    sample = Sample(path=sample_path or str(tmp / name), name=name, category=category, **sample_fields)
    report = AnalysisReport(sample=sample)
    cfg = config()
    ctx = AnalysisContext(report=report, config=cfg, options=AnalysisOptions(dynamic=False), output_dir=tmp / "out",
                          environment=EnvironmentInfo(), tools=ToolLocator(cfg))
    ctx.shared["_test_tmp"] = str(tmp)
    if whitelist is not None:
        ctx.shared["_whitelist"] = whitelist
    ctx.tracker = tracker
    return ctx


def cleanup(ctx: AnalysisContext) -> None:
    tmp = ctx.shared.get("_test_tmp")
    if tmp and Path(tmp).name.startswith(TEMP_PREFIX):
        shutil.rmtree(tmp, ignore_errors=True)


def run_plugin(cls, ctx: AnalysisContext, **options):
    """Run a plugin with option overrides (in memory only - the shared Config is never modified)."""
    plugin = cls(config())
    if options:
        base_opt = plugin.opt

        def opt(key, default=None, _overrides=options):
            return _overrides[key] if key in _overrides else base_opt(key, default)

        plugin.opt = opt
    plugin.run(ctx)
    return plugin
