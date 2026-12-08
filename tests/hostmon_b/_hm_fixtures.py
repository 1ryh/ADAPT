"""Shared helpers for the hostmon_b tests (event logs, enhanced logging, handles, memory)."""

from __future__ import annotations

import shutil
import subprocess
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
from adapt.core.models import AnalysisReport, ProcessInfo, Sample  # noqa: E402
from adapt.core.tools import ToolLocator  # noqa: E402

CREATE_NO_WINDOW = 0x08000000
MARKER = "ADAPTTest_hostmon_b"


class FakeTracker:
    """Minimal stand-in for :class:`adapt.core.process_tracker.ProcessTracker`."""

    def __init__(self, pids: Iterable[int] = (), images: Optional[dict] = None):
        self.pids = {int(p) for p in pids}
        self.images = {int(k): v for k, v in (images or {}).items()}

    def is_tracked(self, pid) -> bool:
        try:
            return int(pid) in self.pids
        except (TypeError, ValueError):
            return False

    def tree_pids(self) -> set[int]:
        return set(self.pids)

    def alive_tree_pids(self) -> list[int]:
        try:
            import psutil
            return [p for p in sorted(self.pids) if psutil.pid_exists(p)]
        except Exception:
            return sorted(self.pids)

    def processes(self, only_tree: bool = False) -> list[ProcessInfo]:
        return [self.get(p) for p in sorted(self.pids)]

    def get(self, pid: int) -> Optional[ProcessInfo]:
        if int(pid) not in self.pids:
            return None
        image = self.images.get(int(pid), "")
        return ProcessInfo(pid=int(pid), name=image.rsplit("\\", 1)[-1], image=image, in_tree=True)

    def image_of(self, pid: int) -> str:
        return self.images.get(int(pid), "")


def temp_dir(test_case) -> Path:
    """Fresh ``%TEMP%\\adapt_hostmon_b_*`` directory removed when the test ends."""
    path = Path(tempfile.mkdtemp(prefix="adapt_hostmon_b_"))
    test_case.addCleanup(shutil.rmtree, path, True)
    return path


def make_ctx(tmp: Path, tracker=None, overrides: Optional[dict] = None) -> AnalysisContext:
    """Analysis context built from the default configuration only (never saved)."""
    cfg = Config(user_file=tmp / "nonexistent_user_config.yaml")
    for key, value in (overrides or {}).items():
        cfg.set(key, value)
    sample = tmp / f"{MARKER}.ps1"
    sample.write_text(f"# {MARKER}\n", encoding="utf-8")
    ctx = AnalysisContext(report=AnalysisReport(sample=Sample(path=str(sample), name=sample.name)), config=cfg,
                          options=AnalysisOptions(), output_dir=tmp / "out", environment=EnvironmentInfo(),
                          tools=ToolLocator(cfg))
    ctx.tracker = tracker
    now = time.time()
    ctx.execution.monitor_start = now
    ctx.execution.launch_time = now
    return ctx


def spawn(args: list[str], ready_token: Optional[str] = None, timeout: float = 30.0) -> tuple[subprocess.Popen, str]:
    """Start a benign helper process; optionally wait until it prints ``ready_token``."""
    proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            creationflags=CREATE_NO_WINDOW, text=True, encoding="utf-8", errors="replace")
    line = ""
    if ready_token:
        deadline = time.time() + timeout
        while time.time() < deadline:
            line = proc.stdout.readline() if proc.stdout else ""
            if ready_token in line:
                break
            if proc.poll() is not None:
                raise RuntimeError(f"helper exited early with code {proc.returncode}")
        else:  # pragma: no cover - slow machine
            raise RuntimeError("helper did not become ready")
    return proc, line.strip()


def kill(proc: Optional[subprocess.Popen]) -> None:
    if proc is None:
        return
    try:
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=10)
    except Exception:
        pass
    for stream in (proc.stdout, proc.stderr):
        try:
            if stream:
                stream.close()
        except Exception:
            pass


def powershell(script: str) -> list[str]:
    return ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script]
