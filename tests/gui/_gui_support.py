"""Shared helpers for the GUI tests.

Import this module FIRST (before anything from ``adapt``): it switches Qt to the
offscreen platform and points ``ADAPT_CONFIG`` (and ``APPDATA``, used for the log
folder) to a private temp directory, so the real ``config.yaml`` and user data are
never touched. The GUI never runs dynamic analysis in these tests: the temp config
disables it and offscreen physical-host questions are always answered with "skip".
"""

from __future__ import annotations

import glob
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
TEMP = tempfile.gettempdir()
WORK = os.path.join(TEMP, f"adapt_gui_{os.getpid()}")
OUT_ROOT = os.path.join(TEMP, "adapt_gui_out")
SHOTS = os.path.join(TEMP, "adapt_gui_shots")
CONFIG_FILE = os.path.join(WORK, "config.yaml")
SLOW_PLUGIN_PATTERNS = ("ghidra", "capa", "floss", "die", "decompil")
BENIGN_SOURCE = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "System32", "whoami.exe")
CONFIG_TEXT = """general:
  open_report_when_done: false
  output_dir: {out}
analysis:
  dynamic: false
"""

os.environ["QT_QPA_PLATFORM"] = "offscreen"
# The offscreen platform ships no fonts: point it to the Windows fonts so screenshots are readable.
os.environ.setdefault("QT_QPA_FONTDIR", os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Fonts"))
os.makedirs(WORK, exist_ok=True)
os.makedirs(SHOTS, exist_ok=True)
os.environ["ADAPT_CONFIG"] = CONFIG_FILE
os.environ["APPDATA"] = os.path.join(WORK, "appdata")


def reset_config() -> None:
    """(Re)write the temp user configuration."""
    with open(CONFIG_FILE, "w", encoding="utf-8") as fh:
        fh.write(CONFIG_TEXT.format(out=os.path.join(OUT_ROOT, "default").replace("\\", "/")))


reset_config()
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from PySide6.QtCore import QEventLoop, QTimer  # noqa: E402
from PySide6.QtGui import QFont  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

_APP = None
_THEMED = False


def app() -> QApplication:
    """The (single) QApplication of the test process, dark theme + Segoe UI on first use."""
    global _APP, _THEMED
    instance = QApplication.instance()
    if instance is None:
        instance = QApplication(["adapt-gui-tests"])
    _APP = instance
    if not _THEMED:
        from adapt.gui import theme

        _THEMED = True
        instance.setFont(QFont("Segoe UI", 9))
        # Closing the last window must not post a quit event that would end a later nested loop.
        instance.setQuitOnLastWindowClosed(False)
        theme.apply_theme(instance, "dark")
    return instance


def process(ms: int = 50) -> None:
    """Process events for about *ms* milliseconds."""
    end = time.monotonic() + ms / 1000.0
    while True:
        QApplication.processEvents(QEventLoop.ProcessEventsFlag.AllEvents, 20)
        if time.monotonic() >= end:
            break
        time.sleep(0.005)


def wait_until(predicate, timeout: float = 30.0, step_ms: int = 50) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        process(step_ms)
    return bool(predicate())


def wait_signal(signal, timeout: float = 30.0):
    """Wait for *signal*; returns the list of its arguments (``None`` on timeout)."""
    result: list = []
    loop = QEventLoop()

    def _got(*args):
        result.append(list(args))
        loop.quit()

    signal.connect(_got)
    timer = QTimer()
    timer.setSingleShot(True)
    timer.timeout.connect(loop.quit)
    timer.start(int(timeout * 1000))
    loop.exec()
    timer.stop()
    try:
        signal.disconnect(_got)
    except (RuntimeError, TypeError):
        pass
    return result[0] if result else None


def config():
    from adapt.core.config import Config

    return Config()


def slow_plugins(cfg=None) -> list[str]:
    """Names of installed plugins that may take minutes (decompilers...) - disabled in tests."""
    from adapt.core.registry import PluginManager

    manager = PluginManager(cfg or config())
    manager.discover()
    return [r.name for r in manager.all_records()
            if any(p in r.name.lower() for p in SLOW_PLUGIN_PATTERNS)]


def disable_slow_plugins(cfg) -> list[str]:
    names = slow_plugins(cfg)
    for name in names:
        cfg.set_plugin_enabled(name, False)  # in memory only - never saved
    return names


def benign_copy(tag: str = "") -> str:
    """Copy of a benign Windows binary (whoami.exe) named ADAPTTest_gui_*.exe in the temp work dir."""
    folder = os.path.join(WORK, "samples")
    os.makedirs(folder, exist_ok=True)
    target = os.path.join(folder, f"ADAPTTest_gui_{tag or 'sample'}.exe")
    if not os.path.isfile(target):
        shutil.copyfile(BENIGN_SOURCE, target)
    return target


def make_cli_report(timeout: int = 300) -> str:
    """Run ``python -m adapt analyze <benign copy> --no-dynamic`` and return the report.json path."""
    sample = benign_copy("cli")
    out = os.path.join(OUT_ROOT, "cli")
    existing = sorted(glob.glob(os.path.join(out, "*", "report.json")), key=os.path.getmtime)
    if existing:
        return existing[-1]
    os.makedirs(out, exist_ok=True)
    cmd = [sys.executable, "-m", "adapt", "analyze", sample, "--no-dynamic", "-o", out]
    slow = slow_plugins()
    if slow:
        cmd += ["--disable", ",".join(slow)]
    env = dict(os.environ, PYTHONPATH=ROOT, PYTHONIOENCODING="utf-8")
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = subprocess.run(cmd, cwd=ROOT, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=timeout, creationflags=flags)
    reports = sorted(glob.glob(os.path.join(out, "*", "report.json")), key=os.path.getmtime)
    if not reports:
        raise AssertionError(f"CLI analysis produced no report.json (rc={proc.returncode}):\n"
                             f"{proc.stdout[-2000:]}\n{proc.stderr[-4000:]}")
    return reports[-1]


def save_shot(widget, name: str) -> str:
    """grab() *widget* into %TEMP%\\adapt_gui_shots\\<name>.png (left there for review).

    A hidden top-level widget is shown (offscreen) for the grab so that its layouts and scroll
    areas get their real geometry, and hidden again afterwards.
    """
    shown_here = widget.isWindow() and not widget.isVisible()
    if shown_here:
        widget.show()
        process(150)
    process(30)
    path = os.path.join(SHOTS, f"{name}.png")
    pixmap = widget.grab()
    if shown_here:
        widget.hide()
    if not pixmap.save(path, "PNG"):
        raise AssertionError(f"could not save screenshot {path}")
    return path


def synthetic_report() -> dict:
    """Small but complete report (built with ``adapt.core.models``) covering every ReportView tab."""
    from adapt.core import models as m

    name = "ADAPTTest_gui_synthetic.exe"
    image = rf"C:\Samples\{name}"
    report = m.AnalysisReport(sample=m.Sample(
        path=image, name=name, size=123456, md5="0" * 32, sha1="1" * 40, sha256="a" * 64,
        file_type="PE32 executable (GUI) Intel 80386", category="pe", extension=".exe"))
    report.meta = {"tool": "ADAPT", "tool_version": "1.0.0", "started": "2026-12-07T12:00:00",
                   "finished": "2026-12-07T12:01:00", "duration_seconds": 60.0,
                   "environment": {"hostname": "TESTVM", "is_vm": True, "vm_type": "VMware", "is_admin": True},
                   "options": {"static": True, "dynamic": True, "timeout": 60}}
    report.score, report.verdict = 55, "suspicious"
    report.add_process(m.ProcessInfo(pid=4000, ppid=1000, name=name, image=image, command_line=name, user="test",
                                     start_time="2026-12-07T12:00:01", is_root=True))
    report.add_process(m.ProcessInfo(pid=4010, ppid=4000, name="cmd.exe", image=r"C:\Windows\System32\cmd.exe",
                                     command_line="cmd.exe /c whoami", start_time="2026-12-07T12:00:02"))
    report.add_process(m.ProcessInfo(pid=900, ppid=1, name="svchost.exe", image=r"C:\Windows\System32\svchost.exe",
                                     command_line="svchost.exe -k netsvcs", in_tree=False, noise=True))
    report.add_command(m.CommandEvent(kind="process", command="cmd.exe /c whoami", interpreter="cmd.exe",
                                      pid=4010, timestamp="2026-12-07T12:00:02", source="sysmon"))
    report.add_command(m.CommandEvent(kind="powershell_decoded", command="powershell -enc VwByAGkAdABlAA==",
                                      interpreter="powershell.exe", decoded="Write", pid=4010,
                                      timestamp="2026-12-07T12:00:03", source="powershell"))
    run_key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
    report.add_registry(m.RegistryEvent(action="value_set", key=run_key, value_name="updater",
                                        data=r"C:\Users\test\AppData\Roaming\updater.exe", pid=4000, process=name,
                                        timestamp="2026-12-07T12:00:04", attributed=True))
    report.add_registry(m.RegistryEvent(action="value_set", key=r"HKLM\SOFTWARE\ADAPTTestNoise", value_name="x",
                                        data="1", pid=900, process="svchost.exe", noise=True))
    report.add_file(m.FileEvent(action="created", path=r"C:\Users\test\AppData\Roaming\updater.exe", size=2048,
                                sha256="b" * 64, pid=4000, process=name, is_executable=True, attributed=True,
                                timestamp="2026-12-07T12:00:05"))
    report.add_file(m.FileEvent(action="deleted", path=image, pid=4000, process=name))
    report.add_file(m.FileEvent(action="modified", path=r"C:\Windows\Temp\ADAPTTest_noise.log", pid=900,
                                process="svchost.exe", noise=True))
    report.add_dns(m.DnsRecord(query="example.invalid", qtype="A", answers=["192.0.2.10"], pid=4000, process=name,
                               timestamp="2026-12-07T12:00:06"))
    report.add_dns(m.DnsRecord(query="www.msftconnecttest.com", qtype="A", answers=["192.0.2.99"],
                               whitelisted=True))
    report.add_http(m.HttpRequest(method="GET", host="example.invalid", uri="/payload.bin",
                                  url="http://example.invalid/payload.bin", user_agent="ADAPTTest",
                                  dst_ip="192.0.2.10", dst_port=80, response_status=200, pid=4000, process=name))
    report.add_tls(m.TlsSession(sni="secure.example.invalid", dst_ip="192.0.2.11", ja3="0" * 32,
                                tls_version="TLS 1.2", pid=4000, process=name))
    report.add_connection(m.Connection(protocol="tcp", dst_ip="192.0.2.10", dst_port=80, src_ip="10.0.0.5",
                                       src_port=50000, state="ESTABLISHED", app_protocol="http",
                                       domain="example.invalid", pid=4000, process=name))
    report.add_ioc("domain", "example.invalid", "dynamic:dns")
    report.add_ioc("ip", "192.0.2.10", "dynamic:network")
    report.add_ioc("url", "http://example.invalid/payload.bin", "dynamic:http", context="payload download")
    report.add_ioc("sha256", "b" * 64, "dynamic:files")
    report.add_ioc("domain", "www.msftconnecttest.com", "dynamic:dns", whitelisted=True)
    report.add_finding(m.Finding(id="persistence.run_key", name="Writes to a Run key", severity=8,
                                 category="persistence", description="Autostart entry created", source="registry",
                                 mitre=["T1547.001"], evidence=[run_key + r"\updater"]))
    report.add_finding(m.Finding(id="static.packed", name="Packed section", severity=5, category="static",
                                 description="High entropy section .upx1", source="pe"))
    report.add_finding(m.Finding(id="network.http", name="Contacts a remote host", severity=3, category="c2",
                                 description="HTTP request", source="network"))
    report.rules = [
        m.GeneratedRule(rule_type="yara", name="ADAPT_synthetic", validated=True,
                        content="rule ADAPT_synthetic { strings: $a = \"ADAPTTest\" condition: $a }"),
        m.GeneratedRule(rule_type="sigma", name="ADAPT synthetic run key",
                        content="title: ADAPT synthetic\nlogsource:\n  product: windows\ndetection:\n  sel:\n"
                                "    TargetObject|contains: CurrentVersion\\Run\n  condition: sel\n"),
        m.GeneratedRule(rule_type="snort2", name="ADAPT synthetic http",
                        content='alert tcp any any -> any 80 (msg:"ADAPT synthetic"; sid:1000001; rev:1;)'),
    ]
    report.static = {"pe": {"machine": "i386", "sections": [{"name": ".text", "entropy": 6.1},
                                                         {"name": ".upx1", "entropy": 7.9}]},
                     "strings": {"count": 2, "interesting": ["http://example.invalid/payload.bin"]}}
    report.dynamic = {"duration": 60, "exit_code": 0, "screenshots": []}
    report.timeline = [
        {"timestamp": "2026-12-07T12:00:01", "source": "process", "event": "process_start",
         "description": f"{name} started", "pid": 4000},
        {"timestamp": "2026-12-07T12:00:04", "source": "registry", "event": "value_set",
         "description": "Run key written", "pid": 4000},
    ]
    report.add_artifact(m.Artifact(kind="log", path=r"logs\adapt.log", description="Analysis log", size=10))
    report.plugin_status = {
        "hashes": m.PluginStatus(name="hashes", category="static", status="ok", duration=0.1),
        "ghidra": m.PluginStatus(name="ghidra", category="static", status="skipped", message="not installed"),
        "procmon": m.PluginStatus(name="procmon", category="dynamic", status="unavailable", message="missing"),
        "network": m.PluginStatus(name="network", category="dynamic", status="error", message="boom"),
    }
    report.add_error("network", "boom", "Traceback (synthetic)")
    report.add_warning("Synthetic warning for the GUI tests")
    return report.to_dict()


def cleanup(keep_outputs: bool = False) -> None:
    """Remove the per-process temp dir and (unless kept) the analysis outputs; screenshots stay."""
    shutil.rmtree(WORK, ignore_errors=True)
    if not keep_outputs and os.environ.get("ADAPT_GUI_KEEP") != "1":
        shutil.rmtree(OUT_ROOT, ignore_errors=True)
