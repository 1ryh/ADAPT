"""System state monitor: diff logic, parsers and IOC / command derivation on
synthetic snapshots, plus a short live run limited to named pipes and
listening ports (only an own pipe and an own loopback socket are created).

Nothing on the system is modified by the synthetic tests; the .lnk parser test
writes a shortcut into a fresh ``%TEMP%\\adapt_hostmon_a_*`` folder.
"""

from __future__ import annotations

import base64
import os
import socket
import time
import unittest

from tests.hostmon_a._fixtures import MARKER, FakeTracker, assert_json_safe, make_ctx, temp_dir

from adapt.plugins.dynamic import _sysstate_collect as sc  # noqa: E402
from adapt.plugins.dynamic import _sysstate_derive as sd  # noqa: E402
from adapt.plugins.dynamic import system_state as ss  # noqa: E402
from adapt.plugins.dynamic.system_state import SystemStateMonitor  # noqa: E402

try:
    import win32file
    import win32pipe
except ImportError:  # pragma: no cover
    win32file = win32pipe = None

try:
    import win32com.client as win32com_client
except ImportError:  # pragma: no cover
    win32com_client = None

ENCODED = base64.b64encode("Write-Host hi".encode("utf-16-le")).decode("ascii")
TASK_NS = "http://schemas.microsoft.com/windows/2004/02/mit/task"
EMPTY = {"added": [], "removed": [], "changed": []}

SAMPLE_TASK_XML = f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="{TASK_NS}">
  <RegistrationInfo>
    <Date>2026-12-07T10:00:00</Date>
    <Author>{MARKER} author</Author>
    <Description>unit test task</Description>
  </RegistrationInfo>
  <Triggers>
    <TimeTrigger>
      <StartBoundary>2031-01-01T09:00:00</StartBoundary>
      <Enabled>true</Enabled>
    </TimeTrigger>
    <LogonTrigger>
      <UserId>HOST\\user</UserId>
      <Delay>PT30S</Delay>
      <Repetition><Interval>PT5M</Interval></Repetition>
      <Enabled>false</Enabled>
    </LogonTrigger>
    <EventTrigger>
      <Subscription>&lt;QueryList&gt;&lt;/QueryList&gt;</Subscription>
    </EventTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <Enabled>true</Enabled>
    <Hidden>true</Hidden>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>C:\\Program Files\\{MARKER}\\tool.exe</Command>
      <Arguments>-x 1</Arguments>
      <WorkingDirectory>C:\\Temp</WorkingDirectory>
    </Exec>
    <ComHandler>
      <ClassId>{{01234567-89AB-CDEF-0123-456789ABCDEF}}</ClassId>
      <Data>payload</Data>
    </ComHandler>
    <Exec>
      <Command>powershell.exe</Command>
      <Arguments>-NoProfile -enc {ENCODED}</Arguments>
    </Exec>
  </Actions>
</Task>
"""


def simple_task_xml(command: str, arguments: str = "") -> str:
    args = f"<Arguments>{arguments}</Arguments>" if arguments else ""
    return (f'<Task version="1.2" xmlns="{TASK_NS}"><RegistrationInfo><Author>{MARKER}</Author></RegistrationInfo>'
            "<Triggers><TimeTrigger><StartBoundary>2031-01-01T09:00:00</StartBoundary></TimeTrigger></Triggers>"
            "<Settings><Enabled>true</Enabled></Settings>"
            f"<Actions><Exec><Command>{command}</Command>{args}</Exec></Actions></Task>")


def svc(name: str, binary_path: str, state: str = "running", start_type: str = "auto",
        stype: str = "own_process", **extra) -> dict:
    item = {"name": name, "display_name": name, "binary_path": binary_path, "start_type": start_type, "type": stype,
            "account": "LocalSystem", "state": state, "pid": 0}
    item.update(extra)
    return item


# =============================================================================== pure diff logic
class DiffLogicTests(unittest.TestCase):
    def test_diff_items_added_removed_changed(self):
        before = {"a": {"name": "A", "x": 1, "y": None}, "b": {"name": "B", "x": 1}, "c": {"name": "C", "x": 1, "y": 2}}
        after = {"a": {"name": "A", "x": 2, "y": 5}, "c": {"name": "C", "x": 1, "y": None}, "d": {"name": "D"}}
        diff = sc.diff_items(before, after, ("x", "y"))
        self.assertEqual(diff["added"], [{"name": "D"}])
        self.assertEqual(diff["removed"], [{"name": "B", "x": 1}])
        # y is unknown (None) on one side of both a and c -> never reported as changed
        self.assertEqual(diff["changed"], [{"key": "a", "name": "A", "fields": ["x"], "before": {"x": 1},
                                            "after": {"x": 2}}])

    def test_diff_items_sorted_and_without_fields(self):
        before = {"k2": {"name": "two"}, "k1": {"name": "one", "v": 1}}
        after = {"k4": {"name": "four"}, "k3": {"name": "three"}, "k1": {"name": "one", "v": 2}}
        diff = sc.diff_items(before, after)  # no compared fields -> nothing is "changed"
        self.assertEqual([i["name"] for i in diff["added"]], ["three", "four"])
        self.assertEqual([i["name"] for i in diff["removed"]], ["two"])
        self.assertEqual(diff["changed"], [])

    def test_display_name(self):
        self.assertEqual(sc.display_name({"path": r"\Task", "name": "Task"}, "k"), r"\Task")
        self.assertEqual(sc.display_name({"location": r"HKCU\Run", "name": "X"}, "k"), r"HKCU\Run\X")
        self.assertEqual(sc.display_name({"name": "X"}, "k"), "X")
        self.assertEqual(sc.display_name({"line": "1.2.3.4 host"}, "k"), "1.2.3.4 host")
        self.assertEqual(sc.display_name({}, "fallback"), "fallback")

    def test_diff_volatile_short_lived_objects(self):
        before = {"p1": {"name": "p1"}, "p0": {"name": "p0"}}
        observed = {"p2": {"name": "p2", "first_seen": "t1", "last_seen": "t1"},
                    "p3": {"name": "p3", "first_seen": "t2", "last_seen": "t3"}}
        final = {"p1": {"name": "p1"}, "p3": {"name": "p3"}, "p4": {"name": "p4"}}
        diff = sc.diff_volatile(before, observed, final)
        self.assertEqual([(i["name"], i["present_at_end"]) for i in diff["added"]],
                         [("p2", False), ("p3", True), ("p4", True)])
        self.assertEqual(diff["added"][1]["first_seen"], "t2")  # the observed entry (with first_seen) wins
        self.assertEqual(diff["removed"], [{"name": "p0"}])
        self.assertNotIn("present_at_end", observed["p2"])  # inputs are not mutated

    def test_cap_diff(self):
        diff = {"added": list(range(15)), "removed": list(range(3)), "changed": list(range(12)),
                "state_changes": list(range(11)), "sha256_before": "x"}
        self.assertEqual(sc.cap_diff(diff, 10), 5 + 2 + 1)
        self.assertEqual([len(diff[k]) for k in ("added", "removed", "changed", "state_changes")], [10, 3, 10, 10])
        self.assertEqual(diff["added"], list(range(10)))
        self.assertEqual(sc.cap_diff(diff, 10), 0)

    def test_state_changes(self):
        before = {"s": {"name": "S", "state": "stopped"}, "t": {"name": "T", "state": "running"},
                  "u": {"name": "U", "state": ""}, "gone": {"name": "G", "state": "running"}}
        after = {"s": {"name": "S", "state": "running"}, "t": {"name": "T", "state": "running"},
                 "u": {"name": "U", "state": "running"}, "new": {"name": "N", "state": "running"}}
        self.assertEqual(sc.state_changes(before, after),
                         [{"key": "s", "name": "S", "before": "stopped", "after": "running"}])


class NoiseTests(unittest.TestCase):
    def test_default_pipe_noise(self):
        compiled, invalid = sc.compile_noise(sc.DEFAULT_PIPE_NOISE)
        self.assertEqual(invalid, [])
        noise = ["PSHost.133456789012345678.1234.DefaultAppDomain.powershell", "mojo.1234.5678.123456789012",
                 "{01234567-89ab-cdef-0123-456789abcdef}", "01234567-89AB-CDEF-0123-456789ABCDEF",
                 "01234567-89ab-cdef-0123-456789abcdef.12", r"LOCAL\mojo.1.2", r"LOCAL\anything",
                 r"Winsock2\CatalogChangeListener-1a2-0", "crashpad_1234_ABCDEFGH", "chrome.sync.1.2.3",
                 "dotnet-diagnostic-1234-5678-socket", r"Sessions\1\AppContainerNamedObjects\S-1-15-2-1\x",
                 "Win32Pipes.000012a4.00000002", r"uv\0000020D1234", "vscode-git-1234-sock"]
        for name in noise:
            self.assertTrue(sc.is_noise(name, compiled), name)
        signal = [f"{MARKER}_Pipe", "msagent_1a2b", "evil_pipe", "lsass", "MSSE-1234-server", "postex_1234",
                  "01234567-89ab-cdef-0123-456789abcdef-suffix", "status_42"]
        for name in signal:
            self.assertFalse(sc.is_noise(name, compiled), name)
        self.assertFalse(sc.is_noise("", compiled))

    def test_default_service_noise(self):
        compiled, invalid = sc.compile_noise(sc.DEFAULT_SERVICE_NOISE)
        self.assertEqual(invalid, [])
        for name in ("MpKsl1a2b3c4d", "mpksl0F0F0F0F", "PROCMON24", "PROCEXP152"):
            self.assertTrue(sc.is_noise(name, compiled), name)
        for name in (f"{MARKER}_Svc", "MpKslDrv", "MpKsl1a2b3c4d5", "WinDefend", "PROCMON"):
            self.assertFalse(sc.is_noise(name, compiled), name)

    def test_invalid_and_blank_patterns(self):
        compiled, invalid = sc.compile_noise(["(unclosed", "  ", "", r"^ok$"])
        self.assertEqual(invalid, ["(unclosed"])
        self.assertEqual([p.pattern for p in compiled], [r"^ok$"])
        self.assertTrue(sc.is_noise("OK", compiled))  # case-insensitive


# =============================================================================== parsers
class ParserTests(unittest.TestCase):
    def test_parse_task_xml(self):
        item = sc.parse_task_xml(SAMPLE_TASK_XML)
        self.assertTrue(item["enabled"])
        self.assertTrue(item["hidden"])
        self.assertEqual(item["author"], f"{MARKER} author")
        self.assertEqual(item["description"], "unit test task")
        self.assertEqual(item["date"], "2026-12-07T10:00:00")
        self.assertEqual(item["run_as"], "S-1-5-18")
        self.assertEqual(item["run_level"], "HighestAvailable")
        self.assertEqual(item["logon_type"], "")
        self.assertEqual(item["actions"], [
            {"type": "exec", "path": f"C:\\Program Files\\{MARKER}\\tool.exe", "arguments": "-x 1",
             "working_dir": r"C:\Temp"},
            {"type": "com_handler", "class_id": "{01234567-89AB-CDEF-0123-456789ABCDEF}", "data": "payload"},
            {"type": "exec", "path": "powershell.exe", "arguments": f"-NoProfile -enc {ENCODED}", "working_dir": ""},
        ])
        self.assertEqual(item["triggers"], [
            {"type": "TimeTrigger", "start": "2031-01-01T09:00:00"},
            {"type": "LogonTrigger", "user": "HOST\\user", "delay": "PT30S", "enabled": False, "repetition": "PT5M"},
            {"type": "EventTrigger", "subscription": "<QueryList></QueryList>"},
        ])

    def test_parse_task_xml_defaults(self):
        item = sc.parse_task_xml(f'<Task xmlns="{TASK_NS}"><Actions><ShowMessage><Title>t</Title></ShowMessage>'
                                 "<SendEmail><To>a@b.invalid</To><Server>smtp.invalid</Server></SendEmail>"
                                 "<Unknown/></Actions></Task>")
        self.assertTrue(item["enabled"])
        self.assertFalse(item["hidden"])
        self.assertEqual(item["triggers"], [])
        self.assertEqual(item["run_as"], "")
        self.assertEqual(item["actions"], [{"type": "show_message", "title": "t"},
                                           {"type": "send_email", "to": "a@b.invalid", "server": "smtp.invalid"},
                                           {"type": "Unknown"}])

    def test_task_item(self):
        good = sc._task_item(f"\\Folder\\{MARKER}_Task", simple_task_xml(r"C:\Windows\System32\notepad.exe"))
        self.assertEqual(good["path"], f"\\Folder\\{MARKER}_Task")
        self.assertEqual(good["name"], f"{MARKER}_Task")
        self.assertEqual(good["actions"][0]["path"], r"C:\Windows\System32\notepad.exe")
        self.assertNotIn("parse_error", good)
        bad = sc._task_item(f"\\{MARKER}_Bad", "<Task><broken")
        self.assertEqual(bad["name"], f"{MARKER}_Bad")
        self.assertIsNone(bad["actions"])
        self.assertIsNone(bad["enabled"])
        self.assertTrue(bad["parse_error"])
        assert_json_safe(self, bad)

    def test_parse_schtasks_xml(self):
        text = ('<?xml version="1.0" encoding="UTF-16"?>\r\n<Tasks>\r\n'
                f"  <!-- \\{MARKER}_Task -->\r\n" + simple_task_xml("notepad.exe") + "\r\n"
                "  <!-- \\Microsoft\\Windows\\Foo\\Bar Baz -->\r\n"
                + simple_task_xml("cmd.exe", "/c echo 1") + "\r\n</Tasks>\r\n")
        tasks = sc.parse_schtasks_xml(text)
        self.assertEqual(sorted(tasks), [f"\\{MARKER}_task".lower(), "\\microsoft\\windows\\foo\\bar baz"])
        self.assertEqual(tasks[f"\\{MARKER}_task".lower()]["path"], f"\\{MARKER}_Task")
        self.assertEqual(tasks["\\microsoft\\windows\\foo\\bar baz"]["name"], "Bar Baz")
        self.assertEqual(tasks["\\microsoft\\windows\\foo\\bar baz"]["actions"][0]["arguments"], "/c echo 1")
        self.assertEqual(sc.parse_schtasks_xml(""), {})

    def test_parse_hosts_and_diff(self):
        base = "# comment\n127.0.0.1   localhost  # trailing\n\n::1 localhost\n"
        before = sc.parse_hosts(base)
        self.assertEqual(before["127.0.0.1 localhost"], {"line": "127.0.0.1 localhost", "ip": "127.0.0.1",
                                                         "names": ["localhost"]})
        self.assertEqual(sorted(before), ["127.0.0.1 localhost", "::1 localhost"])
        after = sc.parse_hosts(base + f"  10.6.6.6\t{MARKER}.example   alias.example\n")
        key = f"10.6.6.6 {MARKER}.example alias.example".lower()
        self.assertEqual(after[key]["names"], [f"{MARKER}.example", "alias.example"])
        diff = sc.diff_items(before, after, sc.COMPARE_FIELDS["hosts_file"])
        self.assertEqual([i["line"] for i in diff["added"]], [f"10.6.6.6 {MARKER}.example alias.example"])
        self.assertEqual(diff["removed"], [])

    def test_collect_hosts_reads_utf16_files(self):
        tmp = temp_dir(self)
        path = tmp / "hosts"
        content = f"127.0.0.1 localhost\r\n10.6.6.6 {MARKER}.example\r\n"
        path.write_bytes(b"\xff\xfe" + content.encode("utf-16-le"))
        data, errors = sc.collect_hosts({"hosts_path": str(path)})
        entries = data["hosts_file"]
        self.assertEqual(errors, {})
        self.assertIn(f"10.6.6.6 {MARKER}.example".lower(), entries)
        meta = entries[sc.HOSTS_FILE_KEY]
        self.assertEqual(meta["size"], path.stat().st_size)
        self.assertEqual(len(meta["sha256"]), 64)
        missing, errors = sc.collect_hosts({"hosts_path": str(tmp / "missing")})
        self.assertEqual(missing, {"hosts_file": {}})
        self.assertIn("hosts_file", errors)

    def test_type_names(self):
        self.assertEqual(sc.service_type_name(0x10), "own_process")
        self.assertEqual(sc.service_type_name(0x30), "own_process|share_process")
        self.assertEqual(sc.service_type_name(0x1), "kernel_driver")
        self.assertEqual(sc.service_type_name(0x2), "file_system_driver")
        self.assertEqual(sc.service_type_name(0xE0), "share_process|user_service|user_service_instance")
        self.assertEqual(sc.service_type_name(0), "0x0")
        self.assertEqual(sc.service_type_name("abc"), "abc")
        self.assertTrue(sc.is_driver_type(1))
        self.assertTrue(sc.is_driver_type(2))
        self.assertFalse(sc.is_driver_type(0x10))
        self.assertFalse(sc.is_driver_type(None))
        self.assertEqual(sc.share_type_name(0), "disk")
        self.assertEqual(sc.share_type_name(0x80000000), "disk|special")
        self.assertEqual(sc.share_type_name(3), "ipc")
        self.assertEqual(sc.share_type_name(0x80000003), "ipc|special")
        self.assertEqual(sc.share_type_name(0x40000000), "disk|temporary")
        self.assertEqual(sc.share_type_name(1), "print_queue")
        self.assertEqual(sc.share_type_name(7), "type_7")
        self.assertEqual(sc.share_type_name(None), "disk")
        self.assertEqual(sc.share_type_name(-2147483648), "disk|special")  # signed 32-bit from NetShareEnum

    @unittest.skipIf(win32com_client is None, "pywin32 (win32com) not available")
    def test_lnk_target(self):
        tmp = temp_dir(self)
        target = tmp / f"{MARKER} target.txt"
        target.write_text("benign\n", encoding="utf-8")
        link = tmp / f"{MARKER}.lnk"
        shell = win32com_client.Dispatch("WScript.Shell")
        shortcut = shell.CreateShortcut(str(link))
        shortcut.TargetPath = str(target)
        shortcut.Arguments = f"/A {MARKER}"
        shortcut.Save()
        shortcut = shell = None
        self.assertTrue(link.is_file())
        self.assertEqual(sc.lnk_target(str(link)).lower(), f"{target} /A {MARKER}".lower())

    def test_lnk_target_robustness(self):
        tmp = temp_dir(self)
        not_lnk = tmp / "plain.lnk"
        not_lnk.write_bytes(b"MZ" + b"\x00" * 200)
        self.assertEqual(sc.lnk_target(str(not_lnk)), "")
        short = tmp / "short.lnk"
        short.write_bytes(b"\x4c\x00\x00\x00" + b"\x00" * 10)
        self.assertEqual(sc.lnk_target(str(short)), "")
        garbage = tmp / "garbage.lnk"
        garbage.write_bytes(b"\x4c\x00\x00\x00" + b"\xff" * 300)
        self.assertIsInstance(sc.lnk_target(str(garbage)), str)  # never raises on malformed links

    def test_clean_and_iso(self):
        self.assertEqual(sc.clean(None), "")
        self.assertEqual(sc.clean("a\x00b"), "ab")
        self.assertEqual(sc.clean("x" * 20, 10), "x" * 10 + "... (20 chars)")
        self.assertEqual(sc.clean(123), "123")
        self.assertEqual(sc.clean("\ud800abc"), "?abc")
        self.assertEqual(sc.iso(0), "")
        self.assertEqual(sc.iso(None), "")
        now = time.time()
        self.assertAlmostEqual(ss._iso_epoch(sc.iso(now)), now, delta=0.01)
        self.assertEqual(ss._iso_epoch(""), 0.0)
        self.assertEqual(ss._iso_epoch("not a date"), 0.0)


# =============================================================================== derivation helpers
class DeriveTests(unittest.TestCase):
    def test_first_token_and_interpreter(self):
        self.assertEqual(sd.first_token('"C:\\Program Files\\x.exe" -a'), "C:\\Program Files\\x.exe")
        self.assertEqual(sd.first_token("cmd.exe /c dir"), "cmd.exe")
        self.assertEqual(sd.first_token('"unterminated'), "unterminated")
        self.assertEqual(sd.first_token("   "), "")
        self.assertEqual(sd.interpreter_of("%COMSPEC% /c echo hi"), "cmd.exe")
        self.assertEqual(sd.interpreter_of('"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" -nop'),
                         "powershell.exe")
        self.assertEqual(sd.interpreter_of("powershell -nop"), "powershell.exe")
        self.assertEqual(sd.interpreter_of("C:/Windows/System32/cmd.exe /c x"), "cmd.exe")
        self.assertEqual(sd.interpreter_of("RUNDLL32.EXE shell32.dll,Control_RunDLL"), "rundll32.exe")
        self.assertEqual(sd.interpreter_of(r"C:\Windows\System32\notepad.exe"), "")
        self.assertEqual(sd.interpreter_of(""), "")

    def test_decode_powershell(self):
        for flag in ("-enc", "-EncodedCommand", "-ec", "-e", "/enc", "-EncodedC"):
            self.assertEqual(sd.decode_powershell(f"powershell.exe -NoP {flag} {ENCODED}"), "Write-Host hi", flag)
        self.assertEqual(sd.decode_powershell(f'powershell.exe -enc {ENCODED} -NoExit'), "Write-Host hi")
        self.assertEqual(sd.decode_powershell(f"powershell.exe -ExecutionPolicy Bypass -enc {ENCODED}"),
                         "Write-Host hi")
        # -ExecutionPolicy / -ErrorAction are not prefixes of -EncodedCommand
        self.assertEqual(sd.decode_powershell(f"powershell.exe -ExecutionPolicy {ENCODED}"), "")
        self.assertEqual(sd.decode_powershell(f"powershell.exe -ErrorAction {ENCODED}"), "")
        control = base64.b64encode(b"\x01\x00" * 20).decode("ascii")  # decodes to control characters only
        self.assertEqual(sd.decode_powershell(f"powershell.exe -enc {control}"), "")
        self.assertEqual(sd.decode_powershell("powershell.exe -enc !!notbase64!!"), "")
        self.assertEqual(sd.decode_powershell("powershell.exe -Command Get-Date"), "")
        self.assertEqual(sd.decode_powershell(""), "")

    def test_action_commands(self):
        self.assertEqual(sd.quote_path(r"C:\Program Files\a.exe"), r'"C:\Program Files\a.exe"')
        self.assertEqual(sd.quote_path(r'"C:\x y\a.exe"'), r'"C:\x y\a.exe"')
        self.assertEqual(sd.quote_path(r"C:\a.exe"), r"C:\a.exe")
        exec_action = {"type": "exec", "path": r"C:\Program Files\a.exe", "arguments": " -x "}
        self.assertEqual(sd.action_command(exec_action), r'"C:\Program Files\a.exe" -x')
        self.assertEqual(sd.action_command({"type": "exec", "path": "notepad.exe"}), "notepad.exe")
        self.assertEqual(sd.action_command({"type": "com_handler", "class_id": "{x}"}), "")
        self.assertEqual(sd.action_command({"type": "exec", "path": "", "arguments": "-x"}), "")
        self.assertEqual(sd.action_command(None), "")
        actions = [exec_action, {"type": "com_handler"}, dict(exec_action), {"type": "exec", "path": "cmd.exe",
                                                                             "arguments": "/c echo 1"}]
        self.assertEqual(sd.exec_commands(actions), [r'"C:\Program Files\a.exe" -x', "cmd.exe /c echo 1"])
        self.assertEqual(sd.exec_commands(None), [])

    def test_task_summary(self):
        item = sc.parse_task_xml(SAMPLE_TASK_XML)
        text = sd.task_summary(item)
        self.assertEqual(text, f'new scheduled task; actions: "C:\\Program Files\\{MARKER}\\tool.exe" -x 1; '
                               "COM handler {01234567-89AB-CDEF-0123-456789ABCDEF}; "
                               f"powershell.exe -NoProfile -enc {ENCODED}; "
                               "triggers: TimeTrigger, LogonTrigger, EventTrigger; "
                               "hidden, highest privileges, runs as SYSTEM")
        self.assertEqual(sd.task_summary({}), "new scheduled task; actions: none; triggers: none")
        self.assertEqual(sd.task_summary({"run_as": "NT AUTHORITY\\SYSTEM"}, "changed"),
                         "changed; actions: none; triggers: none; runs as NT AUTHORITY\\SYSTEM")
        self.assertEqual(sd.task_summary({"run_as": "HOST\\user", "run_level": "LeastPrivilege"}),
                         "new scheduled task; actions: none; triggers: none")

    def test_wmi_consumer_commands(self):
        cmd = f"powershell.exe -NoP -enc {ENCODED}"
        self.assertEqual(sd.wmi_consumer_commands({"kind": "consumer", "properties": {"CommandLineTemplate": cmd}}),
                         [(cmd, "powershell.exe")])
        self.assertEqual(sd.wmi_consumer_commands({"kind": "consumer",
                                                   "properties": {"ExecutablePath": r"C:\x\a.exe"}}),
                         [(r"C:\x\a.exe", "")])
        script = 'CreateObject("WScript.Shell").Run "notepad.exe"'
        self.assertEqual(sd.wmi_consumer_commands({"kind": "consumer", "properties": {
            "ScriptText": script, "ScriptingEngine": "VBScript"}}), [(script, "vbscript")])
        self.assertEqual(sd.wmi_consumer_commands({"kind": "consumer", "properties": {
            "ScriptFileName": r"C:\x\a.vbs"}}), [(r"C:\x\a.vbs", "scrcons.exe")])
        self.assertEqual(sd.wmi_consumer_commands({"kind": "filter", "properties": {"Query": "SELECT 1"}}), [])
        self.assertEqual(sd.wmi_consumer_commands({}), [])

    def test_bits_urls(self):
        item = {"files": [{"remote": "https://example.invalid/a.bin", "local": r"C:\x\a.bin"},
                          {"remote": r"\\server\share\f.bin", "local": r"C:\x\f.bin"},
                          {"remote": "HTTP://EXAMPLE.invalid/b"}]}
        self.assertEqual(sd.bits_urls(item), [("https://example.invalid/a.bin", r"C:\x\a.bin"),
                                              ("HTTP://EXAMPLE.invalid/b", "")])
        self.assertEqual(sd.bits_urls({}), [])
        self.assertEqual(sd.bits_urls(None), [])


# =============================================================================== monitor (synthetic snapshots)
class MonitorPublishTests(unittest.TestCase):
    def _monitor(self, overrides=None, pids=()):
        tmp = temp_dir(self)
        ctx = make_ctx(tmp, tracker=FakeTracker(pids), overrides=overrides)
        mon = SystemStateMonitor(ctx.config)
        mon._configure(ctx)
        now = time.time()
        mon._started = True
        mon._before_time = now - 30.0
        mon._after_time = now
        return ctx, mon

    @staticmethod
    def _set(mon, cat, before, after, observed=None):
        mon._before[cat] = before
        mon._after[cat] = after
        if cat in sc.VOLATILE:
            mon._observed[cat] = dict(observed or {})

    def test_full_synthetic_publish(self):
        ctx, mon = self._monitor(pids={4242})
        t1 = sc.iso(mon._before_time + 5)
        new_svc, user_svc, new_drv = f"{MARKER}_Svc", f"{MARKER}_UserSvc_1a2b3", f"{MARKER}_Drv"
        svc_cmd = f'"C:\\Program Files\\{MARKER}\\svc.exe" -k run'
        mod_path = f"C:\\Users\\Public\\{MARKER}_new.exe"
        drv_path = f"System32\\drivers\\{MARKER}.sys"
        self._set(mon, "services",
                  {"svc_a": svc("Svc_A", r"C:\a.exe"), "svc_mod": svc("Svc_Mod", r"C:\old.exe", state="stopped")},
                  {"svc_a": svc("Svc_A", r"C:\a.exe", state="stopped"),
                   "svc_mod": svc("Svc_Mod", mod_path, state="stopped"),
                   new_svc.lower(): svc(new_svc, svc_cmd),
                   user_svc.lower(): svc(user_svc, r"C:\Windows\system32\svchost.exe -k x",
                                         stype="share_process|user_service|user_service_instance")})
        self._set(mon, "drivers", {},
                  {"mpksl1a2b3c4d": svc("MpKsl1a2b3c4d", r"\??\C:\ProgramData\Microsoft\Windows Defender\MpKslDrv.sys",
                                        start_type="demand", stype="kernel_driver"),
                   new_drv.lower(): svc(new_drv, drv_path, start_type="system", stype="kernel_driver")})
        task_path = f"\\{MARKER}_Task"
        existing = {"path": "\\Existing", "name": "Existing", "enabled": True, "hidden": False, "author": "x",
                    "run_as": "user", "run_level": "LeastPrivilege",
                    "actions": [{"type": "exec", "path": r"C:\old.exe", "arguments": "", "working_dir": ""}],
                    "triggers": [{"type": "LogonTrigger"}]}
        existing_after = dict(existing, actions=existing["actions"] + [
            {"type": "exec", "path": "cmd.exe", "arguments": f"/c echo {MARKER}_mod", "working_dir": ""}])
        self._set(mon, "scheduled_tasks", {"\\existing": existing},
                  {"\\existing": existing_after,
                   task_path.lower(): sc._task_item(task_path, simple_task_xml(r"C:\Windows\System32\notepad.exe"))})
        guid = "{01234567-89ab-cdef-0123-456789abcdef}"
        pshost = "PSHost.1.2.DefaultAppDomain.powershell"
        self._set(mon, "named_pipes", {"lsass": {"name": "lsass"}},
                  {"lsass": {"name": "lsass"}, f"{MARKER}_LatePipe".lower(): {"name": f"{MARKER}_LatePipe"},
                   guid: {"name": guid}},
                  observed={f"{MARKER}_Pipe".lower(): {"name": f"{MARKER}_Pipe", "first_seen": t1, "last_seen": t1},
                            pshost.lower(): {"name": pshost, "first_seen": t1, "last_seen": t1}})
        rpc = {"proto": "tcp", "ip": "0.0.0.0", "port": 135, "pid": 900, "process": "svchost.exe"}
        self._set(mon, "listening_ports", {"tcp:0.0.0.0:135:900": rpc},
                  {"tcp:0.0.0.0:135:900": dict(rpc),
                   "udp:0.0.0.0:5353:1111": {"proto": "udp", "ip": "0.0.0.0", "port": 5353, "pid": 1111,
                                             "process": "other.exe"}},
                  observed={"tcp:127.0.0.1:50505:4242": {"proto": "tcp", "ip": "127.0.0.1", "port": 50505,
                                                         "pid": 4242, "process": f"{MARKER}_drop.exe",
                                                         "first_seen": t1, "last_seen": t1}})
        wmi_cmd = f"powershell.exe -NoP -enc {ENCODED}"
        self._set(mon, "wmi_subscriptions", {}, {
            f'root\\subscription|commandlineeventconsumer.name="{MARKER}"'.lower(): {
                "namespace": r"root\subscription", "kind": "consumer", "class": "CommandLineEventConsumer",
                "name": MARKER, "properties": {"Name": MARKER, "CommandLineTemplate": wmi_cmd}},
            f'root\\subscription|__eventfilter.name="{MARKER}_filter"'.lower(): {
                "namespace": r"root\subscription", "kind": "filter", "class": "__EventFilter",
                "name": f"{MARKER}_Filter", "properties": {"Query": "SELECT * FROM __InstanceModificationEvent"}}})
        run_loc = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
        self._set(mon, "startup_items", {}, {f"{run_loc}\\{MARKER}".lower(): {
            "location": run_loc, "name": MARKER, "value": r"C:\Windows\System32\notepad.exe", "type": "REG_SZ"}})
        hosts_before = sc.parse_hosts("127.0.0.1 localhost\n")
        hosts_before[sc.HOSTS_FILE_KEY] = {"path": "hosts", "sha256": "aa" * 32, "size": 20}
        hosts_after = sc.parse_hosts(f"127.0.0.1 localhost\n10.6.6.6 {MARKER}.example\n")
        hosts_after[sc.HOSTS_FILE_KEY] = {"path": "hosts", "sha256": "bb" * 32, "size": 48}
        self._set(mon, "hosts_file", hosts_before, hosts_after)
        alice = {"kind": "user", "name": "alice", "disabled": False, "priv": "user", "comment": ""}
        self._set(mon, "local_users", {"user:alice": alice},
                  {"user:alice": dict(alice, priv="admin"),
                   "administrators_member:host\\alice": {"kind": "administrators_member", "name": "HOST\\alice",
                                                         "group": "Administrators"}})
        for cat in ("shares", "defender_exclusions", "bits_jobs"):
            self._set(mon, cat, {}, {})

        mon._publish(ctx)
        info = ctx.report.dynamic["system_state"]
        assert_json_safe(self, info)
        self.assertEqual(info["categories"], list(sc.ALL_CATEGORIES))
        for cat in sc.ALL_CATEGORIES:
            self.assertTrue({"added", "removed", "changed"} <= set(info[cat]), cat)
        self.assertEqual(info["errors"], {})
        self.assertEqual(info["truncated"], {})
        self.assertEqual(info["counts"]["services"], {"before": 2, "after": 4})
        for key in ("seconds", "notes", "timings", "polls", "poll_failures", "settings"):
            self.assertIn(key, info)
        self.assertEqual(info["settings"]["pipe_noise"], list(sc.DEFAULT_PIPE_NOISE))
        self.assertEqual(info["settings"]["bits_mode"], "")

        # services / drivers
        services = info["services"]
        self.assertEqual([(i["name"], i["noise"]) for i in services["added"]], [(new_svc, False), (user_svc, True)])
        self.assertEqual([(c["key"], c["fields"]) for c in services["changed"]], [("svc_mod", ["binary_path"])])
        self.assertEqual(services["state_changes"], [{"key": "svc_a", "name": "Svc_A", "before": "running",
                                                      "after": "stopped"}])
        self.assertEqual([(i["name"], i["noise"]) for i in info["drivers"]["added"]],
                         [(new_drv, False), ("MpKsl1a2b3c4d", True)])

        iocs = {(i.type, i.value): i for i in ctx.report.iocs}
        ioc = iocs[("service", new_svc)]
        self.assertIn("new service created during the analysis", ioc.context)
        self.assertIn(svc_cmd, ioc.context)
        self.assertIn("(start: auto)", ioc.context)
        self.assertEqual(ioc.sources, [ss.SOURCE])
        self.assertNotIn(("service", user_svc), iocs)
        self.assertNotIn(("service", "MpKsl1a2b3c4d"), iocs)
        self.assertIn(f"binary path modified during the analysis: C:\\old.exe -> {mod_path}",
                      iocs[("service", "Svc_Mod")].context)
        self.assertIn("new kernel driver created", iocs[("service", new_drv)].context)

        # scheduled tasks
        self.assertEqual([i["path"] for i in info["scheduled_tasks"]["added"]], [task_path])
        self.assertEqual([c["fields"] for c in info["scheduled_tasks"]["changed"]], [["actions"]])
        self.assertTrue(iocs[("scheduled_task", task_path)].context.startswith(
            r"new scheduled task; actions: C:\Windows\System32\notepad.exe; triggers: TimeTrigger"))
        self.assertTrue(iocs[("scheduled_task", "\\Existing")].context.startswith("scheduled task actions modified"))

        # named pipes / listening ports (volatile)
        pipes = info["named_pipes"]["added"]
        self.assertEqual([(p["name"], p["noise"], p["present_at_end"]) for p in pipes],
                         [(f"{MARKER}_LatePipe", False, True), (f"{MARKER}_Pipe", False, False),
                          (pshost, True, False), (guid, True, True)])
        self.assertEqual(pipes[0]["first_seen"], sc.iso(mon._after_time))
        self.assertEqual(pipes[1]["first_seen"], t1)
        pipe_iocs = {i.value: i for i in ctx.report.iocs if i.type == "pipe"}
        self.assertEqual(set(pipe_iocs), {sc.PIPE_ROOT + f"{MARKER}_Pipe", sc.PIPE_ROOT + f"{MARKER}_LatePipe"})
        self.assertTrue(all(i.confidence == "low" for i in pipe_iocs.values()))
        ports = info["listening_ports"]["added"]
        self.assertEqual([(p["port"], p["in_tree"], p["noise"], p["present_at_end"]) for p in ports],
                         [(50505, True, False, False), (5353, False, True, True)])
        self.assertEqual(info["listening_ports"]["removed"], [])

        # other categories
        self.assertEqual(len(info["wmi_subscriptions"]["added"]), 2)
        self.assertEqual([i["name"] for i in info["startup_items"]["added"]], [MARKER])
        hosts = info["hosts_file"]
        self.assertEqual([i["line"] for i in hosts["added"]], [f"10.6.6.6 {MARKER}.example"])
        self.assertEqual([(c["key"], c["fields"]) for c in hosts["changed"]], [(sc.HOSTS_FILE_KEY, ["sha256", "size"])])
        self.assertEqual((hosts["sha256_before"], hosts["sha256_after"]), ("aa" * 32, "bb" * 32))
        users = info["local_users"]
        self.assertEqual([i["kind"] for i in users["added"]], ["administrators_member"])
        self.assertEqual([(c["before"], c["after"]) for c in users["changed"]], [({"priv": "user"}, {"priv": "admin"})])
        for cat in ("shares", "defender_exclusions", "bits_jobs"):
            self.assertEqual(info[cat], EMPTY, cat)

        # commands
        cmds = {(c.kind, c.command): c for c in ctx.report.commands}
        c = cmds[("service", svc_cmd)]
        self.assertEqual((c.pid, c.source, c.interpreter), (0, ss.SOURCE, ""))
        for tag in ("system_state", f"service:{new_svc}", "start_type:auto"):
            self.assertIn(tag, c.tags)
        self.assertIn("modified", cmds[("service", mod_path)].tags)
        self.assertIn("driver", cmds[("service", drv_path)].tags)
        self.assertIn(f"task:{task_path}", cmds[("scheduled_task", r"C:\Windows\System32\notepad.exe")].tags)
        mod_cmd = cmds[("scheduled_task", f"cmd.exe /c echo {MARKER}_mod")]
        self.assertIn("modified", mod_cmd.tags)
        self.assertEqual(mod_cmd.interpreter, "cmd.exe")
        self.assertFalse(any(c.command == r"C:\old.exe" for c in ctx.report.commands))
        wmi = cmds[("wmi", wmi_cmd)]
        self.assertEqual((wmi.interpreter, wmi.decoded), ("powershell.exe", "Write-Host hi"))
        self.assertIn(f"wmi_consumer:{MARKER}", wmi.tags)
        self.assertIn("class:CommandLineEventConsumer", wmi.tags)
        self.assertEqual(len([c for c in ctx.report.commands if c.kind == "wmi"]), 1)
        self.assertEqual(len(ctx.report.commands), 6)

    def test_bits_creation_time_mode(self):
        ctx, mon = self._monitor(overrides={"plugins.system_state.categories": ["bits_jobs"]})
        mon._bits_mode = "creation_time"
        url = f"https://example.invalid/{MARKER}.bin"
        notify = f"cmd.exe /c echo {MARKER}"
        mon._after["bits_jobs"] = {
            "{old}": {"id": "{old}", "name": "old job", "created": sc.iso(mon._before_time - 3600),
                      "files": [{"remote": "https://example.invalid/old.bin", "local": r"C:\x\old.bin"}],
                      "notify_cmd": ""},
            "{unknown}": {"id": "{unknown}", "name": "no creation time", "created": "", "files": [], "notify_cmd": ""},
            "{edge}": {"id": "{edge}", "name": "edge", "created": sc.iso(mon._before_time - 4), "files": [],
                       "notify_cmd": ""},
            "{new}": {"id": "{new}", "name": f"{MARKER}_Job", "created": sc.iso(mon._after_time - 5),
                      "files": [{"remote": url, "local": r"C:\Users\Public\a.bin"},
                                {"remote": r"\\server\share\f.bin", "local": r"C:\f.bin"}],
                      "notify_cmd": notify},
        }
        mon._publish(ctx)
        info = ctx.report.dynamic["system_state"]
        assert_json_safe(self, info)
        self.assertEqual(info["categories"], ["bits_jobs"])
        self.assertEqual([j["id"] for j in info["bits_jobs"]["added"]], ["{edge}", "{new}"])
        self.assertEqual(info["settings"]["bits_mode"], "creation_time")
        self.assertEqual(info["counts"]["bits_jobs"], {"before": None, "after": 4})
        urls = [(i.value, i.context) for i in ctx.report.iocs if i.type == "url"]
        self.assertEqual(urls, [(url, f"BITS job '{MARKER}_Job' transfer -> C:\\Users\\Public\\a.bin")])
        cmds = [c for c in ctx.report.commands if c.kind == "other"]
        self.assertEqual(len(cmds), 1)
        self.assertEqual((cmds[0].command, cmds[0].interpreter), (notify, "cmd.exe"))
        self.assertIn("bits_notify", cmds[0].tags)
        self.assertIn(f"bits_job:{MARKER}_Job", cmds[0].tags)

    def test_bits_not_running_and_diff_modes(self):
        ctx, mon = self._monitor(overrides={"plugins.system_state.categories": ["bits_jobs"]})
        mon._bits_mode = "not_running"
        mon._after["bits_jobs"] = {"{new}": {"id": "{new}", "name": "x", "created": sc.iso(time.time()), "files": []}}
        mon._publish(ctx)
        self.assertEqual(ctx.report.dynamic["system_state"]["bits_jobs"], EMPTY)

        ctx, mon = self._monitor(overrides={"plugins.system_state.categories": ["bits_jobs"]})
        mon._bits_mode = "diff"
        job_a = {"id": "{a}", "name": "a", "created": "", "files": [], "notify_cmd": ""}
        job_b = {"id": "{b}", "name": f"{MARKER}_B", "created": "", "notify_cmd": "",
                 "files": [{"remote": "http://example.invalid/b", "local": r"C:\b"}]}
        mon._before["bits_jobs"] = {"{a}": job_a}
        mon._after["bits_jobs"] = {"{a}": dict(job_a, files=[{"remote": "http://example.invalid/a", "local": "x"}]),
                                   "{b}": job_b}
        mon._publish(ctx)
        diff = ctx.report.dynamic["system_state"]["bits_jobs"]
        self.assertEqual([j["id"] for j in diff["added"]], ["{b}"])
        self.assertEqual([c["fields"] for c in diff["changed"]], [["files"]])
        self.assertEqual([i.value for i in ctx.report.iocs if i.type == "url"], ["http://example.invalid/b"])

    def test_missing_snapshots(self):
        ctx, mon = self._monitor(overrides={"plugins.system_state.categories": ["services", "named_pipes",
                                                                               "startup_items"]})
        t = sc.iso(time.time())
        mon._before = {"services": {"a": svc("A", r"C:\a.exe")}, "named_pipes": {"lsass": {"name": "lsass"}}}
        mon._after = {"startup_items": {"k": {"location": "L", "name": MARKER, "value": "v", "type": "REG_SZ"}}}
        mon._missing_before = {"startup_items"}
        mon._missing_after = {"services", "named_pipes"}
        mon._observed = {"named_pipes": {"gone": {"name": f"{MARKER}_Gone", "first_seen": t, "last_seen": t}}}
        mon._errors = {"services": ["after snapshot timed out after 20s"]}
        mon._publish(ctx)
        info = ctx.report.dynamic["system_state"]
        self.assertEqual(info["services"], EMPTY)
        self.assertEqual(info["startup_items"], EMPTY)  # no before-snapshot -> no diff (not "everything added")
        self.assertEqual([(p["name"], p["present_at_end"]) for p in info["named_pipes"]["added"]],
                         [(f"{MARKER}_Gone", None)])
        self.assertEqual(info["errors"], {"services": "after snapshot timed out after 20s"})
        self.assertEqual(info["counts"]["services"], {"before": 1, "after": None})
        self.assertIn(("pipe", sc.PIPE_ROOT + f"{MARKER}_Gone"), {(i.type, i.value) for i in ctx.report.iocs})

    def test_truncation(self):
        ctx, mon = self._monitor(overrides={"plugins.system_state.categories": ["named_pipes"],
                                            "plugins.system_state.max_items": 10})
        mon._before = {"named_pipes": {}}
        mon._after = {"named_pipes": {f"{MARKER}_p{i:02d}".lower(): {"name": f"{MARKER}_P{i:02d}"} for i in range(15)}}
        mon._observed = {"named_pipes": {}}
        mon._observed_dropped = {"named_pipes": 2}
        mon._publish(ctx)
        info = ctx.report.dynamic["system_state"]
        self.assertEqual(len(info["named_pipes"]["added"]), 10)
        self.assertEqual(info["truncated"], {"named_pipes": 7})
        self.assertEqual(info["settings"]["max_items"], 10)
        self.assertEqual(len([i for i in ctx.report.iocs if i.type == "pipe"]), 10)

    def test_broken_category_does_not_hide_others(self):
        ctx, mon = self._monitor(overrides={"plugins.system_state.categories": ["services", "startup_items"]})
        mon._before = {"services": {"x": None}, "startup_items": {}}
        mon._after = {"services": {"x": None, "y": None},
                      "startup_items": {"k": {"location": "L", "name": MARKER, "value": "v", "type": "REG_SZ"}}}
        with self.assertLogs("adapt.plugin.system_state", level="WARNING"):
            mon._publish(ctx)
        info = ctx.report.dynamic["system_state"]
        self.assertTrue(info["errors"]["services"].startswith("diff failed: AttributeError"))
        self.assertEqual(info["services"], EMPTY)
        self.assertEqual([i["name"] for i in info["startup_items"]["added"]], [MARKER])
        assert_json_safe(self, info)

    def test_option_validation(self):
        ctx, mon = self._monitor(overrides={
            "plugins.system_state.categories": ["Services", "bogus", " named_pipes ", ""],
            "plugins.system_state.pipe_noise": ["(bad", r"^PSHost\."],
            "plugins.system_state.service_noise": ["[bad"]})
        self.assertEqual(mon._enabled, ["services", "named_pipes"])
        self.assertIn("system_state: unknown categories ignored: bogus", ctx.report.warnings)
        self.assertIn("system_state: invalid noise patterns ignored: (bad, [bad", ctx.report.warnings)
        mon._before = {"services": {}, "named_pipes": {}}
        mon._after = {"services": {}, "named_pipes": {"pshost.1": {"name": "PSHost.1"}, "x": {"name": f"{MARKER}_X"}}}
        mon._observed = {"named_pipes": {}}
        mon._publish(ctx)
        info = ctx.report.dynamic["system_state"]
        self.assertEqual(info["categories"], ["services", "named_pipes"])
        self.assertNotIn("drivers", info)
        self.assertEqual(info["invalid_categories"], ["bogus"])
        self.assertEqual(info["invalid_noise_patterns"], ["(bad", "[bad"])
        self.assertEqual(info["settings"]["pipe_noise"], [r"^PSHost\."])
        self.assertEqual(info["settings"]["service_noise"], [])
        self.assertEqual([(p["name"], p["noise"]) for p in info["named_pipes"]["added"]],
                         [(f"{MARKER}_X", False), ("PSHost.1", True)])

    def test_not_started(self):
        tmp = temp_dir(self)
        ctx = make_ctx(tmp, tracker=FakeTracker())
        mon = SystemStateMonitor(ctx.config)
        mon.stop(ctx)  # no-op without start()
        mon.collect(ctx)
        info = ctx.report.dynamic["system_state"]
        self.assertEqual(info["errors"], {"general": "before-snapshot was not taken (plugin did not start)"})
        self.assertEqual(info["seconds"], 0.0)
        for cat in sc.ALL_CATEGORIES:
            self.assertEqual(info[cat], EMPTY, cat)
        self.assertEqual(ctx.report.iocs, [])
        assert_json_safe(self, info)


# =============================================================================== live (own pipe + own socket)
@unittest.skipIf(win32pipe is None or sc.winreg is None, "pywin32 / Windows required")
class LiveVolatileTests(unittest.TestCase):
    def test_own_pipe_and_port_are_observed(self):
        tmp = temp_dir(self)
        ctx = make_ctx(tmp, tracker=FakeTracker({os.getpid()}),
                       overrides={"plugins.system_state.categories": ["named_pipes", "listening_ports"],
                                  "plugins.system_state.poll_interval": 0.25})
        mon = SystemStateMonitor(ctx.config)
        pipe_name = f"{MARKER}_UnitPipe_{os.getpid()}"
        handle = sock = None
        mon.start(ctx)
        try:
            handle = win32pipe.CreateNamedPipe(sc.PIPE_ROOT + pipe_name, win32pipe.PIPE_ACCESS_DUPLEX,
                                               win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_WAIT, 1, 512, 512, 0, None)
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.bind(("127.0.0.1", 0))
            sock.listen(1)
            port = sock.getsockname()[1]
            polls_at_creation = mon._polls
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline and mon._polls < polls_at_creation + 3:
                time.sleep(0.05)
            win32file.CloseHandle(handle)  # the pipe is gone before the after-snapshot
            handle = None
            mon.before_terminate(ctx)
            mon.stop(ctx)  # the socket is still listening -> present at the end
        finally:
            if handle is not None:
                win32file.CloseHandle(handle)
            if sock is not None:
                sock.close()
            mon._stop_poller(final_poll=False)
        mon.collect(ctx)
        info = ctx.report.dynamic["system_state"]
        assert_json_safe(self, info)
        self.assertEqual(info["categories"], ["named_pipes", "listening_ports"])
        self.assertGreaterEqual(info["polls"], 3)
        self.assertNotIn("named_pipes", info["errors"])
        self.assertNotIn("listening_ports", info["errors"])
        pipes = {p["name"]: p for p in info["named_pipes"]["added"]}
        self.assertIn(pipe_name, pipes)
        self.assertIs(pipes[pipe_name]["present_at_end"], False)
        self.assertFalse(pipes[pipe_name]["noise"])
        self.assertTrue(pipes[pipe_name]["first_seen"])
        self.assertIn(("pipe", sc.PIPE_ROOT + pipe_name), {(i.type, i.value) for i in ctx.report.iocs})
        ports = [p for p in info["listening_ports"]["added"] if p["port"] == port and p["proto"] == "tcp"]
        self.assertEqual(len(ports), 1, info["listening_ports"]["added"][:5])
        self.assertEqual((ports[0]["pid"], ports[0]["in_tree"], ports[0]["noise"], ports[0]["present_at_end"]),
                         (os.getpid(), True, False, True))
        self.assertEqual(ports[0]["ip"], "127.0.0.1")


if __name__ == "__main__":
    unittest.main()
