"""Shared helpers for the hostmon_a tests (registry, filesystem, system state, screenshots).

All temporary files live in ``%TEMP%\\adapt_hostmon_a_*`` and are removed when a
test ends; every artefact created on the real system carries the marker
``ADAPTTest_hostmon_a``.
"""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
import time
from pathlib import Path
from typing import Iterable, Optional

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from adapt.core.config import Config  # noqa: E402
from adapt.core.context import AnalysisContext, AnalysisOptions  # noqa: E402
from adapt.core.environment import EnvironmentInfo  # noqa: E402
from adapt.core.models import AnalysisReport, Sample  # noqa: E402
from adapt.core.tools import ToolLocator  # noqa: E402

try:  # Windows only
    import winreg
except ImportError:  # pragma: no cover
    winreg = None  # type: ignore[assignment]

MARKER = "ADAPTTest_hostmon_a"
PYTHON = ROOT / ".venv" / "Scripts" / "python.exe"


def pause(seconds: float = 0.08) -> None:
    """Registry LastWriteTime has clock-tick granularity: separate steps a little."""
    time.sleep(seconds)


# --------------------------------------------------------------- registry
def _guard(sub: str) -> None:
    if MARKER.lower() not in sub.lower():  # never touch keys that are not ours
        raise ValueError(f"refusing to modify a registry key without the test marker: {sub}")


def reg_set(sub: str, name: str, vtype: int, data) -> None:
    """Create ``HKCU\\<sub>`` (if needed) and set one value."""
    _guard(sub)
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, sub, 0, winreg.KEY_WRITE) as key:
        winreg.SetValueEx(key, name, 0, vtype, data)


def reg_create(sub: str) -> None:
    _guard(sub)
    winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, sub, 0, winreg.KEY_WRITE).Close()


def reg_delete_value(sub: str, name: str) -> None:
    _guard(sub + "\\" + name)
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, sub, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, name)
    except FileNotFoundError:
        pass


def reg_delete_tree(sub: str) -> None:
    """Recursively delete ``HKCU\\<sub>`` (a missing key is fine)."""
    _guard(sub)
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, sub, 0, winreg.KEY_READ)
    except FileNotFoundError:
        return
    children = []
    with key:
        index = 0
        while True:
            try:
                children.append(winreg.EnumKey(key, index))
            except OSError:
                break
            index += 1
    for child in children:
        reg_delete_tree(sub + "\\" + child)
    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, sub)
    except FileNotFoundError:
        pass


def reg_exists(sub: str) -> bool:
    try:
        winreg.OpenKey(winreg.HKEY_CURRENT_USER, sub).Close()
        return True
    except FileNotFoundError:
        return False


def reg_value(sub: str, name: str):
    """``(data, type)`` of a value or ``None`` when key/value do not exist."""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, sub) as key:
            return winreg.QueryValueEx(key, name)
    except FileNotFoundError:
        return None


class FakeTracker:
    """Minimal stand-in for :class:`adapt.core.process_tracker.ProcessTracker`."""

    def __init__(self, pids: Iterable[int] = ()):
        self.pids = {int(p) for p in pids}
        self.watch_paths: list[str] = []

    def add_watch_path(self, path: str) -> None:
        self.watch_paths.append(str(path))

    def is_tracked(self, pid) -> bool:
        try:
            return int(pid) in self.pids
        except (TypeError, ValueError):
            return False

    def tree_pids(self) -> set[int]:
        return set(self.pids)


def temp_dir(test_case, suffix: str = "") -> Path:
    """Fresh ``%TEMP%\\adapt_hostmon_a_*`` directory removed when the test ends."""
    path = Path(tempfile.mkdtemp(prefix="adapt_hostmon_a_" + suffix))
    test_case.addCleanup(shutil.rmtree, path, True)
    return path


def make_ctx(tmp: Path, tracker=None, overrides: Optional[dict] = None, launched: bool = True) -> AnalysisContext:
    """Analysis context built from the default configuration only (never saved)."""
    cfg = Config(user_file=tmp / "nonexistent_user_config.yaml")
    for key, value in (overrides or {}).items():
        cfg.set(key, value)
    sample = tmp / f"{MARKER}_sample.ps1"
    sample.write_text(f"# {MARKER}\n", encoding="utf-8")
    ctx = AnalysisContext(report=AnalysisReport(sample=Sample(path=str(sample), name=sample.name)), config=cfg,
                          options=AnalysisOptions(), output_dir=tmp / "out", environment=EnvironmentInfo(),
                          tools=ToolLocator(cfg))
    ctx.tracker = tracker
    now = time.time()
    ctx.execution.monitor_start = now
    if launched:
        ctx.execution.launch_time = now
    return ctx


def assert_json_safe(test_case, data) -> None:
    """``data`` must survive a strict JSON round trip (report.dynamic contract)."""
    try:
        json.dumps(data, allow_nan=False)
    except (TypeError, ValueError) as exc:  # pragma: no cover - failure path
        test_case.fail(f"not JSON serialisable: {exc}")
