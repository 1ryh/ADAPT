"""Shared helpers for the disposable-VM tests (tests/core/test_vm_*.py).

``FakeProvider`` (registered as ``fake_vm``) stands in for Windows Sandbox. Its
``start`` simulates the in-VM guest agent in a background thread: it writes
``status.json`` heartbeats, ``result/report.json`` plus artifacts and finally
``done.json`` into the exchange folder - exactly the files the real agent
writes - so the host side (runner, importer, pipeline) runs unmodified.

In ``loopback`` mode it runs the *real* guest agent (``python -m adapt guest
... --allow-host``) in a subprocess on this machine instead, which exercises
the complete protocol end to end without Windows Sandbox.

Behaviour is chosen per test through configuration keys (``vm.test_*``) so
that providers created by :func:`adapt.core.vm.get_provider` (pipeline tests)
can be steered as well.

Import with (never as ``tests.core._vm_fixtures`` - the provider would register twice)::

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import _vm_fixtures as F
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import uuid
from pathlib import Path
from typing import Any, Optional

ROOT = Path(__file__).resolve().parents[2]
WORK = Path(tempfile.gettempdir()) / f"adapt_vmtest_{os.getpid()}"
WORK.mkdir(parents=True, exist_ok=True)
# keep paths.user_data_dir() (drop-in folders, user config) away from the real profile
os.environ["APPDATA"] = str(WORK / "appdata")
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from adapt.core import vm  # noqa: E402
from adapt.core.config import Config  # noqa: E402
from adapt.core.context import AnalysisContext, AnalysisOptions  # noqa: E402
from adapt.core.environment import EnvironmentInfo  # noqa: E402
from adapt.core.events import EV_PROGRESS, CancelToken, EventBus  # noqa: E402
from adapt.core.filetypes import identify  # noqa: E402
from adapt.core.models import (IOC, AnalysisReport, Artifact, CommandEvent, Connection, DnsRecord,  # noqa: E402
                               FileEvent, Finding, PluginStatus, ProcessInfo, RegistryEvent, Sample)
from adapt.core.tools import ToolLocator  # noqa: E402
from adapt.core.utils import hash_file  # noqa: E402
from adapt.core.vm.base import VMAvailability, VMError, VMProvider  # noqa: E402
from adapt.core.vm.exchange import (BOOTSTRAP_LOG, CANCEL_FILE, CONSOLE_LOG, DONE_FILE, JOB_FILE,  # noqa: E402
                                    REPORT_FILE, RESULT_DIR, STATUS_FILE, write_json_atomic)

BENIGN_SOURCE = Path(os.environ.get("WINDIR", r"C:\Windows")) / "System32" / "whoami.exe"
DYNAMIC_PLUGINS = ("api_trace", "enhanced_logging", "eventlogs", "filesystem", "handles", "memory", "network",
                   "registry", "screenshots", "system_state")
#: plugins switched off for real (loopback) guest runs - slow or noisy, not needed to test the protocol
SLOW_DYNAMIC_PLUGINS = ("api_trace", "enhanced_logging", "eventlogs", "handles", "memory", "screenshots")

GUEST_IN = r"C:\ADAPT_In"
GUEST_OUT = r"C:\ADAPT_Out"
GUEST_ARTIFACTS = GUEST_OUT + r"\result\artifacts"
GUEST_USER = "WDAGUtilityAccount"
GUEST_STAGED = rf"C:\Users\{GUEST_USER}\AppData\Local\Temp\ADAPT_Staging\run1\sample.exe"
GUEST_ENV = {"hostname": "SANDBOX-7F3A", "username": GUEST_USER, "os_name": "Windows", "os_version": "10.0.26100",
             "architecture": "AMD64", "is_admin": True, "is_vm": True, "vm_type": "Windows Sandbox",
             "vm_indicators": ["user WDAGUtilityAccount"], "is_windows_sandbox": True,
             "sysmon_installed": False, "sysmon_service": "", "sysmon_running": False, "frozen": True}
HOST_NAME, HOST_USER = "ANALYST-WS01", "analyst"

PCAP_BYTES = b"\x0a\x0d\x0d\x0a" + b"\x00" * 60
DROPPED_BYTES = b"MZ\x90\x00" + b"\x00" * 124


# ----------------------------------------------------------------- basics
def temp_dir(tag: str = "t") -> Path:
    # another test module's tearDownModule may already have removed WORK (all modules share one process)
    WORK.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix=f"{tag}_", dir=WORK))


def cleanup() -> None:
    shutil.rmtree(WORK, ignore_errors=True)


def wait_for(predicate, timeout: float = 10.0, step: float = 0.02) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(step)
    return bool(predicate())


def make_build(root: Path) -> Path:
    """A fake packaged ADAPT folder (adapt-cli.exe + _internal) for ``vm.adapt_dir``."""
    (root / "_internal").mkdir(parents=True, exist_ok=True)
    (root / "_internal" / "base_library.zip").write_bytes(b"PK\x05\x06" + b"\x00" * 18)
    (root / "adapt-cli.exe").write_bytes(b"MZ fake adapt-cli")
    return root


def make_config(tmp: Path, behaviour: str = "ok", **settings: Any) -> Config:
    """Bundled defaults + a throw-away user file, wired to the fake provider."""
    cfg = Config(user_file=tmp / "user_config.yaml")
    cfg.set("general.output_dir", str(tmp / "out"))
    cfg.set("vm.provider", "fake_vm")
    cfg.set("vm.adapt_dir", str(make_build(tmp / "build")))
    cfg.set("vm.install_sysmon", False)
    cfg.set("vm.test_behaviour", behaviour)
    for key, value in settings.items():
        cfg.set(key.replace("__", "."), value)
    return cfg


def make_sample(tmp: Path, name: str = "sample.exe") -> Path:
    dest = tmp / name
    shutil.copyfile(BENIGN_SOURCE, dest)
    return dest


def host_env(**overrides: Any) -> EnvironmentInfo:
    data = dict(hostname=HOST_NAME, username=HOST_USER, os_name="Windows", os_version="10.0.26200",
                architecture="AMD64", is_admin=False, is_vm=False)
    data.update(overrides)
    return EnvironmentInfo(**data)


def make_options(**overrides: Any) -> AnalysisOptions:
    data = dict(static=False, dynamic=True, timeout=2, baseline_seconds=0, settle_seconds=0, exit_grace_seconds=1)
    data.update(overrides)
    return AnalysisOptions(**data)


def make_sample_model(path: Path) -> Sample:
    hashes = hash_file(path, ("md5", "sha1", "sha256"))
    ftype = identify(path)
    return Sample(path=str(path.resolve()), name=path.name, size=path.stat().st_size, md5=hashes["md5"],
                  sha1=hashes["sha1"], sha256=hashes["sha256"], file_type=ftype.description,
                  category=ftype.category, extension=path.suffix.lower(), mime=ftype.mime)


def make_ctx(tmp: Path, cfg: Config, *, options: Optional[AnalysisOptions] = None,
             env: Optional[EnvironmentInfo] = None, bus: Optional[EventBus] = None,
             cancel: Optional[CancelToken] = None, sample_path: Optional[Path] = None) -> AnalysisContext:
    env = env or host_env()
    sample_path = sample_path or make_sample(tmp)
    report = AnalysisReport(sample=make_sample_model(sample_path))
    report.meta = {"tool": "ADAPT", "analysis_id": f"vmtest_{uuid.uuid4().hex[:10]}", "host": env.to_dict()}
    return AnalysisContext(report=report, config=cfg, options=options or make_options(), output_dir=tmp / "result",
                           environment=env, tools=ToolLocator(cfg), bus=bus or EventBus(),
                           cancel=cancel or CancelToken())


class Recorder:
    """Collects bus events; ``progress`` holds (percent, stage, message) tuples."""

    def __init__(self, bus: EventBus) -> None:
        self.events: list[tuple[str, dict]] = []
        self.lock = threading.Lock()
        bus.subscribe(self._on_event)

    def _on_event(self, event: str, payload: dict) -> None:
        with self.lock:
            self.events.append((event, dict(payload)))

    @property
    def progress(self) -> list[tuple[float, str, str]]:
        with self.lock:
            return [(p.get("percent"), p.get("stage"), p.get("message")) for e, p in self.events if e == EV_PROGRESS]

    def messages(self) -> list[str]:
        return [m or "" for _p, _s, m in self.progress]


# ------------------------------------------------- what the guest produces
def guest_report_dict(job: dict, cancelled: bool = False) -> dict:
    """The report.json a real guest would write (guest paths, guest host), plus hostile extras."""
    s = job["sample"]
    rep = AnalysisReport(sample=Sample(path=GUEST_IN + "\\sample\\" + s["name"], name=s["name"], size=s["size"],
                                       md5=s["md5"], sha1=s["sha1"], sha256=s["sha256"], file_type=s["file_type"],
                                       category=s["category"], extension=s["extension"], mime=s["mime"],
                                       staged_path=GUEST_STAGED))
    rep.meta = {"vm_guest": True, "analysis_id": job.get("analysis_id"), "host": dict(GUEST_ENV),
                "tools": {"sysmon": r"C:\Windows\Sysmon64.exe"}}
    rep.processes = [
        ProcessInfo(pid=4242, ppid=1000, name="sample.exe", image=GUEST_STAGED, command_line=f'"{GUEST_STAGED}"',
                    is_root=True),
        ProcessInfo(pid=4343, ppid=4242, name="cmd.exe", image=r"C:\Windows\System32\cmd.exe",
                    command_line=r"cmd.exe /c whoami /all > C:\Users\Public\who.txt"),
    ]
    rep.commands = [CommandEvent(kind="process", command=r"cmd.exe /c whoami /all > C:\Users\Public\who.txt",
                                 interpreter="cmd.exe", pid=4343)]
    rep.registry = [RegistryEvent(action="value_set", key=r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                                  value_name="updater", data=rf"C:\Users\{GUEST_USER}\AppData\Roaming\evil.exe",
                                  pid=4242, process="sample.exe", attributed=True)]
    rep.files = [FileEvent(action="created", path=rf"C:\Users\{GUEST_USER}\AppData\Roaming\evil.exe",
                           size=len(DROPPED_BYTES), pid=4242, process="sample.exe", attributed=True,
                           is_executable=True, dropped_copy=GUEST_ARTIFACTS + r"\dropped\evil.exe")]
    rep.network.dns = [DnsRecord(query="c2.evil-example.com", answers=["203.0.113.7"], pid=4242,
                                 process="sample.exe", attributed=True)]
    rep.network.connections = [Connection(protocol="tcp", dst_ip="203.0.113.7", dst_port=8443,
                                          domain="c2.evil-example.com", pid=4242, process="sample.exe",
                                          attributed=True)]
    rep.network.pcap_path = GUEST_ARTIFACTS + r"\network\capture.pcapng"
    rep.network.capture_backend = "pktmon"
    rep.iocs = [IOC(type="domain", value="c2.evil-example.com", sources=["dynamic:dns"], confidence="high")]
    rep.findings = [Finding(id="persistence_run_key", name="Run key persistence", severity=7,
                            category="persistence", evidence=[r"HKCU\...\Run\updater"])]
    rep.artifacts = [
        Artifact(kind="pcap", path=GUEST_ARTIFACTS + r"\network\capture.pcapng", description="network capture"),
        Artifact(kind="dropped_file", path=GUEST_ARTIFACTS + r"\dropped\evil.exe", description="dropped file"),
        Artifact(kind="log", path=GUEST_ARTIFACTS + r"\logs\vm_guest.log", description="guest log"),
    ]
    rep.dynamic = {"vm": {"forged": True},
                   "network": {"pcap": GUEST_ARTIFACTS + r"\network\capture.pcapng"},
                   "execution": {"method": "direct", "command_line": f'"{GUEST_STAGED}"', "root_pid": 4242,
                                 "staged_path": GUEST_STAGED, "exit_reason": "stopped" if cancelled else "timeout"}}
    rep.plugin_status = {
        "network": PluginStatus(name="network", category="dynamic", status="ok", message="1 connection"),
        "registry": PluginStatus(name="registry", category="dynamic", status="ok", message="1 change"),
        "yara": PluginStatus(name="yara", category="static", status="ok", message="must not be imported"),
        "not_a_plugin": PluginStatus(name="not_a_plugin", category="dynamic", status="ok", message="unknown"),
    }
    rep.add_error("network", "pktmon hiccup in the guest")
    rep.add_warning("Sysmon was not provided by the host")
    data = rep.to_dict()
    data["processes"].append({"name": "no-pid.exe"})          # missing required field -> dropped
    data["processes"].append("not a dict")                     # wrong type -> dropped
    data["artifacts"].append({"kind": "log", "path": GUEST_ARTIFACTS + r"\..\..\..\Windows\win.ini"})  # escapes
    data["artifacts"].append({"kind": "note", "description": "no path"})                           # no path
    return data


def write_guest_artifacts(result_dir: Path) -> None:
    art = result_dir / "artifacts"
    for sub in ("network", "dropped", "logs"):
        (art / sub).mkdir(parents=True, exist_ok=True)
    (art / "network" / "capture.pcapng").write_bytes(PCAP_BYTES)
    (art / "dropped" / "evil.exe").write_bytes(DROPPED_BYTES)
    (art / "logs" / "vm_guest.log").write_bytes(b"guest log line\r\n")


# --------------------------------------------------------- fake provider
@vm.register_provider
class FakeProvider(VMProvider):
    """A pretend disposable VM. See the module docstring for the behaviours."""

    name = "fake_vm"
    title = "Fake Sandbox"
    instances: list["FakeProvider"] = []

    def __init__(self, config) -> None:
        super().__init__(config)
        self.behaviour = str(config.get("vm.test_behaviour", "ok") or "ok")
        self.available = bool(config.get("vm.test_available", True))
        self.delay = float(config.get("vm.test_delay", 0.05))
        self.stop_result = bool(config.get("vm.test_stop_result", True))
        self.calls: list[str] = []
        self.stop_timeouts: list[float] = []
        self.job_data: dict = {}
        self.cancel_seen = False
        self.closed = threading.Event()        # the VM "window" is gone
        self.thread: Optional[threading.Thread] = None
        self.proc: Optional[subprocess.Popen] = None
        self._console = None
        self.guest_error = ""
        FakeProvider.instances.append(self)

    @classmethod
    def last(cls) -> "FakeProvider":
        return cls.instances[-1]

    # ------------------------------------------------------------ queries
    def availability(self) -> VMAvailability:
        self.calls.append("availability")
        if not self.available:
            return VMAvailability(False, "the fake sandbox is switched off", "Turn it on with vm.test_available.")
        return VMAvailability(True, details={"fake": True})

    def guest_paths(self, job=None) -> dict[str, str]:
        if self.behaviour == "loopback" and job is not None:  # the real agent sees host paths
            return {"in": str(job.in_dir), "out": str(job.out_dir), "adapt": str(job.adapt_dir)}
        return super().guest_paths(job)

    def info(self) -> dict[str, Any]:
        return {"provider": self.name, "title": self.title, "fake_detail": "yes"}

    # ---------------------------------------------------------- lifecycle
    def prepare(self, job) -> None:
        self.calls.append("prepare")
        self.job_data = json.loads((job.in_dir / JOB_FILE).read_text(encoding="utf-8"))
        (job.exchange_dir / "fake.cfg").write_text("fake provider configuration", encoding="utf-8")

    def start(self, job) -> None:
        self.calls.append("start")
        if self.behaviour == "start_fails":
            raise VMError("the fake sandbox refused to start")
        job.started_at = time.time()
        if self.behaviour == "loopback":
            env = dict(os.environ, PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE="1")
            self._console = open(job.out_dir / CONSOLE_LOG, "wb")
            self.proc = subprocess.Popen([sys.executable, "-m", "adapt", "guest", str(job.in_dir / JOB_FILE),
                                          "--out", str(job.out_dir), "--allow-host"],
                                         cwd=str(ROOT), env=env, stdin=subprocess.DEVNULL, stdout=self._console,
                                         stderr=subprocess.STDOUT,
                                         creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            return
        if self.behaviour == "flood":   # the guest fills the output folder straight away
            (job.out_dir / "flood.bin").write_bytes(b"\0" * (2 * 1024 * 1024))
        self.thread = threading.Thread(target=self._guest, args=(job,), name="fake-guest", daemon=True)
        self.thread.start()

    def is_running(self, job) -> Optional[bool]:
        if self.behaviour == "unknown_running":
            return None
        if self.proc is not None:
            return self.proc.poll() is None
        if self.thread is None:
            return False
        return not self.closed.is_set()

    def stop(self, job, timeout: float = 60.0) -> bool:
        self.calls.append("stop")
        self.stop_timeouts.append(timeout)
        if self.proc is not None and self.proc.poll() is None:
            try:
                self.proc.wait(timeout=min(timeout, 60))
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(10)
        self.closed.set()
        if self.thread is not None:
            self.thread.join(5)
        return self.stop_result

    def cleanup(self, job) -> None:
        self.calls.append("cleanup")
        if self._console is not None:
            self._console.close()
            self._console = None

    # ------------------------------------------------------ simulated guest
    def _status(self, out: Path, percent: float, message: str, plugins: Optional[dict] = None) -> None:
        write_json_atomic(out / STATUS_FILE, {"state": "running", "percent": percent, "stage": "dynamic",
                                              "message": message, "plugins": plugins or {}, "pid": 777,
                                              "started": time.time() - 1, "time": time.time()})

    def _done(self, out: Path, state: str, message: str, **extra: Any) -> None:
        data = {"state": state, "message": message, "report": "result/report.json", "environment": dict(GUEST_ENV),
                "summary": {"processes": 2, "network": 1}, "exit_reason": "timeout", "duration_seconds": 3.2,
                "sysmon": {"installed": False, "message": "Sysmon was not provided by the host"},
                "defender": {"requested": False, "disabled": False, "message": ""}, "shutdown": True}
        data.update(extra)
        write_json_atomic(out / DONE_FILE, data)

    def _result(self, job, cancelled: bool = False) -> None:
        result = job.out_dir / RESULT_DIR
        write_guest_artifacts(result)
        write_json_atomic(result / REPORT_FILE, guest_report_dict(self.job_data, cancelled=cancelled))

    def _guest(self, job) -> None:
        out, b = job.out_dir, self.behaviour
        try:
            if b == "no_boot":
                return                                  # window open, agent never starts
            time.sleep(self.delay)
            (out / BOOTSTRAP_LOG).write_text("bootstrap: copied ADAPT to C:\\ADAPT\r\n", encoding="utf-8")
            self._status(out, 31, "Sample running (pid 4242)",
                         {"network": {"status": "running", "message": "capturing"},
                          "registry": {"status": "running", "message": ""},
                          "bogus": {"status": "ok", "message": "not a known plugin"}})
            if b == "close_early":
                time.sleep(self.delay)
                self.closed.set()                       # user closed the window
                return
            if b in ("hang", "flood", "ignore_cancel"):
                while not self.closed.is_set():
                    if (job.in_dir / CANCEL_FILE).exists() and b != "ignore_cancel":
                        self.cancel_seen = True
                        self._result(job, cancelled=True)
                        (out / CONSOLE_LOG).write_text("guest console: stopped by the host\n", encoding="utf-8")
                        self._done(out, "cancelled", "stopped by the host", exit_reason="stopped")
                        return
                    self._status(out, 50, "Sample running")
                    time.sleep(0.05)
                return
            time.sleep(self.delay)
            self._status(out, 60, "Collecting results",
                         {"network": {"status": "ok", "message": "1 connection"},
                          "registry": {"status": "ok", "message": "1 change"}})
            time.sleep(self.delay)
            self._status(out, 75, "Dynamic phase finished")
            (out / CONSOLE_LOG).write_text("guest console output\n", encoding="utf-8")
            if b == "invalid_done":
                (out / DONE_FILE).write_bytes(b"[1, 2, 3]")
                return
            if b == "error_done":
                self._done(out, "error", "the sample is missing in the VM")
                return
            if b == "bad_report":
                (out / RESULT_DIR).mkdir(parents=True, exist_ok=True)
                (out / RESULT_DIR / REPORT_FILE).write_bytes(b"{ this is not json")
            elif b != "no_report":
                self._result(job)
            self._done(out, "done", "dynamic analysis finished")
            time.sleep(self.delay)
            self.closed.set()                           # the guest shuts the VM down
        except Exception:  # pragma: no cover - reported through the test
            self.guest_error = traceback.format_exc()
            self.closed.set()


def reset_providers() -> None:
    FakeProvider.instances.clear()


def read_text(path: Path) -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
