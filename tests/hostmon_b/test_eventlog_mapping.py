"""eventlogs: XML parsing, query helpers, attribution, record mapping and the plugin (fixtures + live checks).

The mapping tests feed synthetic but schema-faithful event XML (Sysmon 1/3/5/8/10/11/12/13/14/17/18/22/25/26,
PowerShell 4103/4104 incl. multi-part blocks, Windows PowerShell 400/600, Security 4688/4697/4698/1102,
System 7045/104, Task Scheduler 106/200, Defender 1116/1117) through the parser and the mapper with a fake
process tracker. The plugin tests replace the event-log backend with a fake query function. The live tests
read the real PowerShell/Operational channel (readable without administrator rights).
"""

from __future__ import annotations

import itertools
import json
import secrets
import subprocess
import sys
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape, quoteattr

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tests.hostmon_b._hm_fixtures import MARKER, FakeTracker, kill, make_ctx, powershell, spawn, temp_dir  # noqa: E402

from adapt.core.models import AnalysisReport, ProcessInfo, Sample, ts_to_iso  # noqa: E402
from adapt.plugins.dynamic import _evtmap, _evtquery  # noqa: E402
from adapt.plugins.dynamic._evtmap import (BITS, DEFAULT_CHANNELS, DEFENDER, DNS_CLIENT, POWERSHELL,  # noqa: E402
                                           POWERSHELL_CORE, SECURITY, SYSMON, SYSTEM, TASK_SCHEDULER,
                                           WINDOWS_POWERSHELL, Attribution, EventMapper)
from adapt.plugins.dynamic._evtparse import (event_id_of, get_field, parse_event_xml, parse_hashes,  # noqa: E402
                                             parse_int, parse_kv_lines, parse_time, xpath_time)
from adapt.plugins.dynamic._evtquery import ChannelResult, build_xpath, collapse_ids, describe_error  # noqa: E402
from adapt.plugins.dynamic.eventlog_monitor import EventLogMonitor  # noqa: E402

NS = "http://schemas.microsoft.com/win/2004/08/events/event"
USER_SID = "S-1-5-21-1111111111-2222222222-3333333333-1001"
HKU_USER = "HKU\\" + USER_SID
ROOT, CHILD, GRANDCHILD, OTHER, LSASS, SYSMON_PID = 4242, 5150, 6160, 7777, 812, 3000
PS_IMAGE = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
CMD_IMAGE = r"C:\Windows\System32\cmd.exe"
WHOAMI_IMAGE = r"C:\Windows\System32\whoami.exe"
OTHER_IMAGE = r"C:\Windows\System32\notepad.exe"
LSASS_IMAGE = r"C:\Windows\System32\lsass.exe"
DROPPED = r"C:\Users\Public\ADAPTTest_hostmon_b.exe"
DOMAIN = "c2.adapttest-hostmon-b.top"
STAGED = r"C:\ADAPTTest\staging\ADAPTTest_hostmon_b.ps1"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
ACCOUNT = r"ADAPTTEST-HOST\analyst"

_records = itertools.count(1000)


# ----------------------------------------------------------------------------- XML builders
def system_time(epoch: float) -> str:
    """epoch -> ``TimeCreated/@SystemTime`` (7 fractional digits like the real event log)."""
    dt = datetime.fromtimestamp(epoch, tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + "%06d0Z" % dt.microsecond


def utc_time(epoch: float) -> str:
    """epoch -> Sysmon ``UtcTime`` (``2026-12-07 17:29:47.123``)."""
    dt = datetime.fromtimestamp(epoch, tz=timezone.utc)
    return dt.strftime("%Y-%m-%d %H:%M:%S.") + "%03d" % (dt.microsecond // 1000)


def guid(n: int) -> str:
    return "{5fb5d5c6-%04x-6574-1a00-%012x}" % (n & 0xFFFF, n)


def sb_id(n: int) -> str:
    return "{%08x-0000-4000-8000-%012x}" % (n, n)


def event_xml(channel: str, provider: str, eid: int, epoch: float, data=None, *, exec_pid: int = 4, level: int = 4,
              data_list=None, userdata=None, record=None, message=None, keywords: str = "0x8000000000000000") -> str:
    rec = next(_records) if record is None else record
    out = [f'<Event xmlns="{NS}"><System>',
           f'<Provider Name={quoteattr(provider)} Guid="{{5770385f-c22a-43e0-bf4c-06f5698ffbd9}}"/>',
           f"<EventID>{eid}</EventID><Version>5</Version><Level>{level}</Level><Task>1</Task>",
           f"<Opcode>0</Opcode><Keywords>{keywords}</Keywords>",
           f'<TimeCreated SystemTime="{system_time(epoch)}"/>',
           f"<EventRecordID>{rec}</EventRecordID><Correlation/>",
           f'<Execution ProcessID="{exec_pid}" ThreadID="1234"/>',
           f"<Channel>{escape(channel)}</Channel><Computer>ADAPTTEST-HOST</Computer>",
           '<Security UserID="S-1-5-18"/></System>']
    if data is not None or data_list is not None:
        out.append("<EventData>")
        out.extend(f"<Data Name={quoteattr(str(k))}>{escape(str(v))}</Data>" for k, v in (data or {}).items())
        out.extend(f"<Data>{escape(str(v))}</Data>" for v in (data_list or []))
        out.append("</EventData>")
    if userdata is not None:
        out.append("<UserData>" + userdata + "</UserData>")
    if message is not None:
        out.append('<RenderingInfo Culture="en-US"><Message>' + escape(message) + "</Message></RenderingInfo>")
    out.append("</Event>")
    return "".join(out)


def sysmon(eid: int, epoch: float, **fields) -> str:
    data = {"RuleName": "-", "UtcTime": utc_time(epoch)}
    data.update({k: str(v) for k, v in fields.items()})
    return event_xml(SYSMON, "Microsoft-Windows-Sysmon", eid, epoch, data, exec_pid=SYSMON_PID)


def sysmon_process(epoch: float, pid: int, ppid: int, image: str, cmdline: str, *, parent_guid=None,
                   parent_image: str = PS_IMAGE) -> str:
    return sysmon(1, epoch, ProcessGuid=guid(pid), ProcessId=pid, Image=image, FileVersion="10.0",
                  Description="ADAPTTest", Product="ADAPTTest", Company="ADAPTTest",
                  OriginalFileName=image.rsplit("\\", 1)[-1], CommandLine=cmdline, CurrentDirectory="C:\\ADAPTTest\\",
                  User=ACCOUNT, LogonGuid=guid(1), LogonId="0x1", TerminalSessionId=1, IntegrityLevel="Medium",
                  Hashes="MD5=" + "EF" * 16 + ",SHA256=" + "AB" * 32 + ",IMPHASH=" + "CD" * 16,
                  ParentProcessGuid=guid(ppid) if parent_guid is None else parent_guid, ParentProcessId=ppid,
                  ParentImage=parent_image, ParentCommandLine=parent_image, ParentUser=ACCOUNT)


def net(epoch: float, pid: int, dst_ip: str, dst_port: int, image: str = PS_IMAGE, initiated: bool = True) -> str:
    return sysmon(3, epoch, ProcessGuid=guid(pid), ProcessId=pid, Image=image, User=ACCOUNT, Protocol="tcp",
                  Initiated="true" if initiated else "false", SourceIsIpv6="false", SourceIp="10.0.0.5",
                  SourceHostname="-", SourcePort=49712, SourcePortName="-", DestinationIsIpv6="false",
                  DestinationIp=dst_ip, DestinationHostname="-", DestinationPort=dst_port, DestinationPortName="-")


def dns(epoch: float, pid: int, query: str, status: str = "0", results: str = "-", image: str = PS_IMAGE) -> str:
    return sysmon(22, epoch, ProcessGuid=guid(pid), ProcessId=pid, QueryName=query, QueryStatus=status,
                  QueryResults=results, Image=image, User=ACCOUNT)


def file_event(eid: int, epoch: float, pid: int, path: str, image: str = PS_IMAGE, **extra) -> str:
    return sysmon(eid, epoch, ProcessGuid=guid(pid), ProcessId=pid, Image=image, TargetFilename=path,
                  CreationUtcTime=utc_time(epoch), User=ACCOUNT, **extra)


def reg_event(eid: int, epoch: float, pid: int, event_type: str, target: str, image: str = PS_IMAGE, **extra) -> str:
    return sysmon(eid, epoch, EventType=event_type, ProcessGuid=guid(pid), ProcessId=pid, Image=image,
                  TargetObject=target, User=ACCOUNT, **extra)


def ps4104(epoch: float, pid: int, text: str, block_id: str, number: int = 1, total: int = 1, path: str = "",
           level: int = 5) -> str:
    return event_xml(POWERSHELL, "Microsoft-Windows-PowerShell", 4104, epoch,
                     {"MessageNumber": number, "MessageTotal": total, "ScriptBlockText": text,
                      "ScriptBlockId": block_id, "Path": path}, exec_pid=pid, level=level)


def ps4103(epoch: float, pid: int, command_name: str, payload: str, script_name: str = "") -> str:
    info = (("Severity", "Informational"), ("Host Name", "ConsoleHost"), ("Host Version", "5.1.19041.1"),
            ("Host Application", "powershell.exe -NoProfile"), ("Engine Version", "5.1.19041.1"),
            ("Pipeline ID", "7"), ("Command Name", command_name), ("Command Type", "Cmdlet"),
            ("Script Name", script_name), ("Command Path", ""), ("Sequence Number", "21"), ("User", ACCOUNT),
            ("Shell ID", "Microsoft.PowerShell"))
    context = "".join(f"        {k} = {v}\r\n" for k, v in info)
    return event_xml(POWERSHELL, "Microsoft-Windows-PowerShell", 4103, epoch,
                     {"ContextInfo": context, "UserData": "", "Payload": payload}, exec_pid=pid)


def ps_engine(epoch: float, host_app: str, event_id: int = 400, exec_pid: int = 0) -> str:
    info = (("NewEngineState", "Available"), ("PreviousEngineState", "None"), ("SequenceNumber", "13"),
            ("HostName", "ConsoleHost"), ("HostVersion", "5.1.19041.1"), ("HostApplication", host_app),
            ("EngineVersion", "5.1.19041.1"), ("RunspaceId", "6a7b"), ("PipelineId", ""), ("CommandName", ""),
            ("CommandType", ""), ("ScriptName", ""), ("CommandPath", ""), ("CommandLine", ""))
    details = "".join(f"\t{k}={v}\r\n" for k, v in info)
    return event_xml(WINDOWS_POWERSHELL, "PowerShell", event_id, epoch, data_list=["Available", "None", details],
                     exec_pid=exec_pid)


def sec4688(epoch: float, new_pid: int, creator: int, image: str, cmdline: str, parent: str = PS_IMAGE,
            label: str = "S-1-16-8192") -> str:
    return event_xml(SECURITY, "Microsoft-Windows-Security-Auditing", 4688, epoch, {
        "SubjectUserSid": "S-1-5-18", "SubjectUserName": "ADAPTTEST-HOST$", "SubjectDomainName": "WORKGROUP",
        "SubjectLogonId": "0x3e7", "NewProcessId": hex(new_pid), "NewProcessName": image,
        "TokenElevationType": "%%1938", "ProcessId": hex(creator), "CommandLine": cmdline,
        "TargetUserSid": USER_SID, "TargetUserName": "analyst", "TargetDomainName": "ADAPTTEST-HOST",
        "TargetLogonId": "0x1", "ParentProcessName": parent, "MandatoryLabel": label},
        keywords="0x8020000000000000")


def sec4697(epoch: float, name: str, image: str, client_pid: int) -> str:
    return event_xml(SECURITY, "Microsoft-Windows-Security-Auditing", 4697, epoch, {
        "SubjectUserSid": USER_SID, "SubjectUserName": "analyst", "SubjectDomainName": "ADAPTTEST-HOST",
        "SubjectLogonId": "0x1", "ServiceName": name, "ServiceFileName": image, "ServiceType": "0x10",
        "ServiceStartType": "3", "ServiceAccount": "LocalSystem", "ClientProcessStartKey": "1",
        "ClientProcessId": client_pid, "ParentProcessId": 1}, keywords="0x8020000000000000")


def sec4698(epoch: float, name: str, command: str, arguments: str, client_pid: int) -> str:
    content = ('<?xml version="1.0" encoding="UTF-16"?><Task version="1.2" '
               'xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Actions Context="Author"><Exec>'
               "<Command>" + escape(command) + "</Command><Arguments>" + escape(arguments) + "</Arguments>"
               "</Exec></Actions></Task>")
    return event_xml(SECURITY, "Microsoft-Windows-Security-Auditing", 4698, epoch, {
        "SubjectUserSid": USER_SID, "SubjectUserName": "analyst", "SubjectDomainName": "ADAPTTEST-HOST",
        "SubjectLogonId": "0x1", "TaskName": name, "TaskContent": content, "ClientProcessStartKey": "1",
        "ClientProcessId": client_pid, "ParentProcessId": 1, "RpcCallClientLocality": 0,
        "FQDN": "ADAPTTEST-HOST"}, keywords="0x8020000000000000")


def svc7045(epoch: float, name: str, image: str, provider: str = "Service Control Manager") -> str:
    return event_xml(SYSTEM, provider, 7045, epoch, {"ServiceName": name, "ImagePath": image,
                                                     "ServiceType": "user mode service", "StartType": "demand start",
                                                     "AccountName": "LocalSystem"}, exec_pid=780)


def task106(epoch: float, name: str, user: str = ACCOUNT) -> str:
    return event_xml(TASK_SCHEDULER, "Microsoft-Windows-TaskScheduler", 106, epoch,
                     {"TaskName": name, "UserContext": user}, exec_pid=1500)


def task200(epoch: float, name: str, action: str) -> str:
    return event_xml(TASK_SCHEDULER, "Microsoft-Windows-TaskScheduler", 200, epoch,
                     {"TaskName": name, "ActionName": action, "TaskInstanceId": guid(99)}, exec_pid=1500)


def defender(eid: int, epoch: float, action: str = "Not Applicable") -> str:
    return event_xml(DEFENDER, "Microsoft-Windows-Windows Defender", eid, epoch, {
        "Product Name": "Microsoft Defender Antivirus", "Threat Name": "HackTool:Win32/ADAPTTest_hostmon_b",
        "Severity Name": "Severe", "Category Name": "Tool", "Path": "file:_" + DROPPED, "Process Name": "Unknown",
        "Detection User": ACCOUNT, "Action Name": action}, exec_pid=2900)


def log_cleared(channel: str, eid: int, epoch: float, cleared: str = "",
                provider: str = "Microsoft-Windows-Eventlog") -> str:
    inner = "<SubjectUserName>analyst</SubjectUserName><SubjectDomainName>ADAPTTEST-HOST</SubjectDomainName>"
    if cleared:
        inner += "<Channel>" + cleared + "</Channel><BackupPath></BackupPath>"
    userdata = ('<LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog">' + inner
                + "</LogFileCleared>")
    return event_xml(channel, provider, eid, epoch, userdata=userdata, exec_pid=1300)


def fake_query(results: dict, calls: list):
    """Stand-in for ``_evtquery.query_events`` with the plugin's ``QueryFunc`` signature."""
    def query(channel, ids, start, end, max_events, cancelled):
        calls.append((channel, list(ids), start, end, max_events, cancelled))
        spec = results.get(channel)
        if isinstance(spec, BaseException):
            raise spec
        if spec is None:
            return ChannelResult(channel, readable=True, enabled=True)
        return spec
    return query


class StartTracker(FakeTracker):
    """FakeTracker whose processes report a start time (PID-reuse checks)."""

    def __init__(self, pids, images, starts):
        super().__init__(pids, images)
        self.starts = dict(starts)

    def get(self, pid):
        info = super().get(pid)
        if info is not None:
            info.start_time = self.starts.get(int(pid), "")
        return info


# ----------------------------------------------------------------------------- parser / query helpers
class ParserTests(unittest.TestCase):
    T0 = datetime(2026, 12, 7, 17, 0, 0, tzinfo=timezone.utc).timestamp()

    def test_parse_time_variants(self):
        utc = timezone.utc
        self.assertEqual(parse_time("2026-12-07T17:29:47.1234567Z"),
                         datetime(2026, 12, 7, 17, 29, 47, 123456, tzinfo=utc).timestamp())
        self.assertEqual(parse_time("2026-12-07 17:29:47.123"),
                         datetime(2026, 12, 7, 17, 29, 47, 123000, tzinfo=utc).timestamp())
        self.assertEqual(parse_time("2026-12-07T12:29:47-05:00"), parse_time("2026-12-07T19:29:47+0200"))
        self.assertEqual(parse_time("2026-12-07T12:29:47-05:00"),
                         datetime(2026, 12, 7, 17, 29, 47, tzinfo=utc).timestamp())
        self.assertEqual(parse_time("2026-12-07T17:29:47"), datetime(2026, 12, 7, 17, 29, 47, tzinfo=utc).timestamp())
        self.assertEqual(parse_time(12.5), 12.5)
        for bad in ("", None, "garbage", "2026-02-30T00:00:00Z"):
            self.assertEqual(parse_time(bad), 0.0, bad)
        epoch = self.T0 + 1.25
        self.assertAlmostEqual(parse_time(system_time(epoch)), epoch, places=6)
        self.assertAlmostEqual(parse_time(utc_time(epoch)), epoch, places=3)
        self.assertAlmostEqual(parse_time(ts_to_iso(epoch)), epoch, places=3)

    def test_xpath_helpers(self):
        self.assertEqual(xpath_time(self.T0 + 90.5), "2026-12-07T17:01:30.500Z")
        self.assertEqual(collapse_ids([5, 3, 4, 4, 10]), [(3, 5), (10, 10)])
        self.assertEqual(
            build_xpath([12, 1, 3, 7, 8, 10, 11], self.T0, self.T0 + 60),
            "*[System[(EventID=1 or EventID=3 or EventID=7 or EventID=8 or (EventID>=10 and EventID<=12)) and "
            "TimeCreated[@SystemTime>='2026-12-07T17:00:00.000Z' and @SystemTime<='2026-12-07T17:01:00.000Z']]]")
        self.assertEqual(build_xpath(), "*")
        self.assertEqual(build_xpath([4104]), "*[System[(EventID=4104)]]")
        self.assertEqual(build_xpath((), self.T0), "*[System[TimeCreated[@SystemTime>='2026-12-07T17:00:00.000Z']]]")
        self.assertEqual(event_id_of('<Event><System><EventID Qualifiers="16384">7045</EventID></System></Event>'),
                         7045)
        self.assertEqual(event_id_of("<Event/>"), 0)
        self.assertEqual(event_id_of(""), 0)

    def test_channel_result_and_error_texts(self):
        result = ChannelResult("X")
        self.assertFalse(result.readable)
        self.assertEqual(result.events, [])
        self.assertIsNone(result.enabled)
        self.assertFalse(result.access_denied)
        self.assertFalse(result.not_found)
        self.assertTrue(ChannelResult("X", error_code=5).access_denied)
        self.assertFalse(ChannelResult("X", error_code=5).not_found)
        for code in (2, 15000, 15007):
            self.assertTrue(ChannelResult("X", error_code=code).not_found, code)
        self.assertEqual(describe_error(5), "access denied (administrator rights required)")
        self.assertEqual(describe_error(15007), "channel not found (not installed on this system)")
        self.assertEqual(describe_error(15001), "invalid query")
        self.assertEqual(describe_error(1234, " boom "), "error 1234: boom")
        self.assertEqual(describe_error(1234), "error 1234")

    def test_parse_event_xml_fields(self):
        epoch = self.T0 + 2.5
        xml = event_xml(SYSMON, "Microsoft-Windows-Sysmon", 1, epoch, {"Image": "a&b<c>", "Empty": ""},
                        exec_pid=SYSMON_PID, record=77, data_list=["unnamed"],
                        userdata="<Root><A>1</A><A>2</A><B/></Root>", message="Process Create:\n")
        ev = parse_event_xml(xml)
        self.assertEqual(ev["event_id"], 1)
        self.assertEqual(ev["provider"], "Microsoft-Windows-Sysmon")
        self.assertEqual(ev["channel"], SYSMON)
        self.assertEqual(ev["computer"], "ADAPTTEST-HOST")
        self.assertEqual((ev["record_id"], ev["pid"], ev["tid"]), (77, SYSMON_PID, 1234))
        self.assertEqual((ev["level"], ev["task"], ev["opcode"], ev["version"]), (4, 1, 0, 5))
        self.assertEqual(ev["keywords"], "0x8000000000000000")
        self.assertEqual(ev["user_sid"], "S-1-5-18")
        self.assertEqual(ev["system_time"], system_time(epoch))
        self.assertAlmostEqual(ev["epoch"], epoch, places=6)
        self.assertEqual(ev["time"], ts_to_iso(ev["epoch"]))
        self.assertEqual(ev["data"], {"Image": "a&b<c>", "Empty": ""})
        self.assertEqual(ev["data_list"], ["unnamed"])
        self.assertEqual(ev["userdata"], {"A": "1", "A_2": "2", "B": ""})
        self.assertEqual(ev["message"], "Process Create:")

    def test_parse_event_xml_dirty_and_invalid(self):
        dirty = ("<Event><System><EventID>1</EventID></System><EventData>"
                 "<Data Name='X'>a&#x1;b\x02c&#65;</Data></EventData></Event>")
        self.assertEqual(parse_event_xml(dirty)["data"]["X"], "abcA")
        for bad in ("", None, "garbage", "<Root><X/></Root>", "<Event><System>"):
            self.assertIsNone(parse_event_xml(bad), bad)
        plain = parse_event_xml("<Event><System><EventID>9</EventID></System><EventData><Data Name='A'>1</Data>"
                                "<Binary>00FF</Binary></EventData></Event>")
        self.assertEqual(plain["event_id"], 9)
        self.assertEqual(plain["data"], {"A": "1", "Binary": "00FF"})
        self.assertEqual((plain["epoch"], plain["time"]), (0.0, ""))
        wrapped = parse_event_xml(f'<Events><Event xmlns="{NS}"><System><EventID>3</EventID></System></Event></Events>')
        self.assertEqual(wrapped["event_id"], 3)


class HelperTests(unittest.TestCase):
    def test_scalar_and_field_helpers(self):
        self.assertEqual(parse_int("1234"), 1234)
        self.assertEqual(parse_int("0x4D2"), 1234)
        self.assertEqual(parse_int(""), 0)
        self.assertEqual(parse_int("abc", -1), -1)
        self.assertEqual(parse_int(None), 0)
        self.assertEqual(parse_int(True), 1)
        self.assertEqual(parse_int(7), 7)
        self.assertEqual(parse_kv_lines("\tHostApplication=powershell.exe -c $x=1\r\n\tHostApplication=second\r\n"
                                        "Host Name = ConsoleHost\r\nEmpty=\r\n"),
                         {"HostApplication": "powershell.exe -c $x=1", "HostName": "ConsoleHost", "Empty": ""})
        self.assertEqual(parse_hashes("MD5=AB,SHA256=CD; IMPHASH=EF,bad,=x,K="),
                         {"md5": "ab", "sha256": "cd", "imphash": "ef"})
        ev = {"data": {"Image": "a", "Empty": ""}, "userdata": {"Channel": "Application"}}
        self.assertEqual(get_field(ev, "image"), "a")
        self.assertEqual(get_field(ev, "Channel"), "Application")
        self.assertEqual(get_field(ev, "Missing", default="d"), "d")
        self.assertEqual(get_field(ev, "Empty", default="d"), "")
        self.assertEqual(get_field(ev, "Missing", "Image"), "a")

    def test_registry_dns_and_text_helpers(self):
        self.assertEqual(_evtmap.parse_reg_details("DWORD (0x0000002a)"), ("42", "REG_DWORD"))
        self.assertEqual(_evtmap.parse_reg_details("QWORD (0x00000001-0x00000002)"), ("4294967298", "REG_QWORD"))
        self.assertEqual(_evtmap.parse_reg_details("Binary Data"), ("", "REG_BINARY"))
        self.assertEqual(_evtmap.parse_reg_details("(Empty)"), ("", ""))
        self.assertEqual(_evtmap.parse_reg_details(DROPPED), (DROPPED, ""))
        self.assertEqual(_evtmap.split_value(r"HKCU\Software\X\Value"), (r"HKCU\Software\X", "Value"))
        self.assertEqual(_evtmap.split_value(r"HKCU\Software\X\(Default)"), (r"HKCU\Software\X", ""))
        self.assertEqual(_evtmap.split_value("NoBackslash"), ("NoBackslash", ""))
        self.assertEqual(_evtmap.parse_dns_results("type:  5 cdn.example.top;::ffff:203.0.113.9;2001:db8::1;"),
                         ["cdn.example.top", "203.0.113.9", "2001:db8::1"])
        self.assertEqual(_evtmap.parse_dns_results("type:  5 alias.top.;"), ["alias.top"])
        self.assertEqual(_evtmap.parse_dns_results("-"), [])
        self.assertEqual(_evtmap.parse_dns_results(""), [])
        self.assertEqual(_evtmap.dns_rcode("0"), "NOERROR")
        self.assertEqual(_evtmap.dns_rcode("9003"), "NXDOMAIN")
        self.assertEqual(_evtmap.dns_rcode(""), "")
        self.assertEqual(_evtmap.dns_rcode("12345"), "12345")
        self.assertEqual(_evtmap.dns_rcode("abc"), "abc")
        self.assertEqual(_evtmap.qtype_name("28"), "AAAA")
        self.assertEqual(_evtmap.qtype_name("1"), "A")
        self.assertEqual(_evtmap.qtype_name(""), "A")
        self.assertEqual(_evtmap.qtype_name("99"), "TYPE99")
        self.assertEqual(_evtmap.rebuild_invocation(
            'CommandInvocation(Write-Output): "Write-Output"\n'
            'ParameterBinding(Write-Output): name="InputObject"; value="hello world"'),
            "Write-Output -InputObject 'hello world'")
        self.assertEqual(_evtmap.rebuild_invocation(
            'CommandInvocation(Get-Process): "Get-Process"\nCommandInvocation(Select-Object): "Select-Object"\n'
            'ParameterBinding(Select-Object): name="First"; value="1"\n'
            'ParameterBinding(Select-Object): name="Force"; value=""'),
            "Get-Process | Select-Object -First 1 -Force")
        self.assertEqual(_evtmap.rebuild_invocation(
            'CommandInvocation(Write-Output): "Write-Output"\n'
            'ParameterBinding(Write-Output): name="InputObject"; value="line1\nline2"'),
            "Write-Output -InputObject 'line1\nline2'")
        self.assertEqual(_evtmap.rebuild_invocation(""), "")
        self.assertEqual(_evtmap.task_command('<Task><Actions><Exec><Command>"C:\\x.exe"</Command>'
                                              "<Arguments>/a &amp; /b</Arguments></Exec></Actions></Task>"),
                         '"C:\\x.exe" /a & /b')
        self.assertEqual(_evtmap.task_command("<Task><Actions><ComHandler><ClassId>{ABC}</ClassId></ComHandler>"
                                              "</Actions></Task>"), "COM handler {ABC}")
        self.assertEqual(_evtmap.task_command(""), "")
        self.assertEqual(_evtmap.defender_paths("file:_C:\\x.exe; process:_pid:1,ProcessStart:2; file:_C:\\x.exe"),
                         "C:\\x.exe; pid:1,ProcessStart:2")
        self.assertEqual(_evtmap.norm_path('"\\\\?\\C:/Temp/X.EXE"'), "c:\\temp\\x.exe")
        self.assertEqual(_evtmap.norm_path("\\??\\C:\\X"), "c:\\x")
        self.assertEqual(_evtmap.basename('"C:\\dir\\file.exe"'), "file.exe")
        self.assertEqual(_evtmap.basename("a/b/c.txt"), "c.txt")
        self.assertEqual(_evtmap.basename(""), "")
        self.assertEqual(_evtmap.norm_guid("{ABC-DEF}"), "abc-def")
        self.assertEqual(_evtmap.norm_guid(None), "")

    def test_channel_helpers(self):
        cases = {"sysmon": SYSMON, "MICROSOFT-WINDOWS-SYSMON/OPERATIONAL": SYSMON, "PowerShell": POWERSHELL,
                 "Windows_PowerShell": WINDOWS_POWERSHELL, "windows powershell": WINDOWS_POWERSHELL,
                 "dns-client": DNS_CLIENT, "pwsh": POWERSHELL_CORE, " bits ": BITS, "Defender": DEFENDER,
                 "TaskScheduler": TASK_SCHEDULER, "ADAPTTest-Custom/Operational": "ADAPTTest-Custom/Operational",
                 "": ""}
        for given, expected in cases.items():
            self.assertEqual(_evtmap.canonical_channel(given), expected, given)
        self.assertNotIn(7, _evtmap.channel_event_ids(SYSMON))
        self.assertIn(7, _evtmap.channel_event_ids(SYSMON, True))
        self.assertIn(22, _evtmap.channel_event_ids(SYSMON))
        self.assertEqual(_evtmap.channel_event_ids(POWERSHELL), [4103, 4104])
        self.assertEqual(_evtmap.channel_event_ids("ADAPTTest-Custom/Operational"), [])
        self.assertEqual(_evtmap.source_of(SYSMON), "sysmon")
        self.assertEqual(_evtmap.source_of(WINDOWS_POWERSHELL), "eventlog:windows_powershell")
        self.assertEqual(_evtmap.source_of("X/Y"), "eventlog:X/Y")
        self.assertEqual(len(DEFAULT_CHANNELS), 10)
        self.assertNotIn(POWERSHELL_CORE, DEFAULT_CHANNELS)

    def test_attribution(self):
        base = 1_000_000.0
        attr = Attribution(FakeTracker([ROOT]), [9100], [STAGED, r"C:\a.js", ""], not_before=base, slack=2)
        self.assertFalse(attr.pid(4))
        self.assertFalse(attr.pid(0))
        self.assertFalse(attr.pid("x"))
        self.assertFalse(attr.pid(ROOT, base - 10))
        self.assertTrue(attr.pid(ROOT, base + 10))
        self.assertTrue(attr.pid(ROOT))
        self.assertTrue(attr.pid(9100, base + 1))
        self.assertFalse(attr.pid(OTHER, base + 1))
        self.assertTrue(attr.after_launch(0))
        self.assertTrue(attr.staged_path(STAGED.upper()))
        self.assertFalse(attr.staged_path(""))
        self.assertTrue(attr.mentions_staged("powershell -File C:/ADAPTTest/staging/ADAPTTest_hostmon_b.ps1"))
        self.assertFalse(attr.mentions_staged("run ADAPTTest_hostmon_b.ps1 now"))
        self.assertTrue(attr.mentions_staged("run ADAPTTest_hostmon_b.ps1 now", names=True))
        self.assertFalse(attr.mentions_staged("open a.js", names=True))   # names shorter than 5 chars are ignored
        self.assertFalse(attr.mentions_staged(""))
        attr.add(CHILD, guid(CHILD).upper(), base + 5)
        self.assertEqual(attr.expanded, {CHILD})
        self.assertTrue(attr.is_guid(guid(CHILD)))
        self.assertFalse(attr.is_guid(""))
        self.assertFalse(attr.pid(CHILD, base + 1))     # event before the child started (PID reuse)
        self.assertTrue(attr.pid(CHILD, base + 6))
        self.assertTrue(attr.pid(CHILD))
        attr.add(ROOT, "", base)
        self.assertEqual(attr.expanded, {CHILD})        # tracked PIDs are not "expanded"


# ----------------------------------------------------------------------------- mapper
class MapperTestBase(unittest.TestCase):
    def setUp(self):
        self.base = float(int(time.time()) - 120)
        self.report = AnalysisReport(sample=Sample(path=STAGED, name="ADAPTTest_hostmon_b.ps1"))
        self.tracker = FakeTracker([ROOT], {ROOT: PS_IMAGE})
        self.mapper = None

    def make_mapper(self, tracker=None, report=None, **kwargs) -> EventMapper:
        tracker = self.tracker if tracker is None else tracker
        report = self.report if report is None else report
        attr = Attribution(tracker, [], [STAGED], not_before=self.base - 2, slack=2)
        return EventMapper(report, attr, user_sid=USER_SID, process_name=tracker.image_of, **kwargs)

    def run_events(self, xmls, tracker=None, report=None, mapper=None, **kwargs) -> dict:
        mapper = mapper or self.make_mapper(tracker, report, **kwargs)
        events = [parse_event_xml(x) for x in xmls]
        self.assertTrue(all(events), "fixture XML did not parse")
        mapper.process(events)
        self.mapper = mapper
        return mapper.finish()


class SysmonMappingTests(MapperTestBase):
    def test_process_tree_expansion_and_termination(self):
        b = self.base
        xmls = [sysmon_process(b + 1, CHILD, ROOT, CMD_IMAGE, "cmd.exe /c whoami /all"),
                sysmon_process(b + 2, GRANDCHILD, CHILD, WHOAMI_IMAGE, "whoami /all", parent_image=CMD_IMAGE),
                sysmon_process(b + 3, OTHER, 999, OTHER_IMAGE, "notepad.exe ADAPTTest"),
                sysmon(5, b + 4, ProcessGuid=guid(CHILD), ProcessId=CHILD, Image=CMD_IMAGE, User=ACCOUNT)]
        summary = self.run_events(list(reversed(xmls)))   # creations are processed first, oldest first
        self.assertEqual(summary["expanded_pids"], [CHILD, GRANDCHILD])
        self.assertEqual(summary["sysmon"], {"1": 3, "5": 1})
        self.assertEqual(summary["sysmon_attributed"], {"1": 2, "5": 1})
        self.assertEqual((summary["added"]["processes"], summary["added"]["commands"]), (2, 2))
        procs = {p.pid: p for p in self.report.processes}
        self.assertEqual(sorted(procs), [CHILD, GRANDCHILD])
        child, grandchild = procs[CHILD], procs[GRANDCHILD]
        self.assertEqual((child.ppid, child.name, child.user, child.integrity), (ROOT, "cmd.exe", ACCOUNT, "Medium"))
        self.assertEqual(child.sha256, "ab" * 32)
        self.assertEqual((child.guid, child.parent_guid), (guid(CHILD), guid(ROOT)))
        self.assertTrue(child.in_tree)
        self.assertEqual(child.sources, ["sysmon"])
        self.assertEqual(child.start_time, ts_to_iso(b + 1))
        self.assertEqual(child.end_time, ts_to_iso(b + 4))
        self.assertEqual(grandchild.ppid, CHILD)
        self.assertEqual(grandchild.end_time, "")
        cmds = {c.command: c for c in self.report.commands}
        self.assertEqual(set(cmds), {"cmd.exe /c whoami /all", "whoami /all"})
        whoami = cmds["whoami /all"]
        self.assertEqual((whoami.kind, whoami.interpreter, whoami.pid, whoami.source, whoami.tags),
                         ("process", "whoami.exe", GRANDCHILD, "sysmon", ["sysmon"]))
        extracts = summary["extracts"][SYSMON]
        self.assertEqual([(e["event_id"], e["pid"]) for e in extracts], [(1, CHILD), (1, GRANDCHILD), (5, CHILD)])
        self.assertTrue(all(e["attributed"] for e in extracts))
        self.assertEqual(extracts[0]["fields"]["CommandLine"], "cmd.exe /c whoami /all")

    def test_pid_reuse_before_tracked_start_is_not_attributed(self):
        b = self.base
        tracker = StartTracker([ROOT], {ROOT: PS_IMAGE}, {ROOT: ts_to_iso(b + 10)})
        summary = self.run_events([
            file_event(11, b + 1, ROOT, r"C:\Users\Public\ADAPTTest_hostmon_b_early.txt"),
            file_event(11, b + 11, ROOT, r"C:\Users\Public\ADAPTTest_hostmon_b_kept.txt"),
            file_event(11, b - 30, ROOT, r"C:\Users\Public\ADAPTTest_hostmon_b_old.txt")], tracker=tracker)
        self.assertEqual([f.path for f in self.report.files], [r"C:\Users\Public\ADAPTTest_hostmon_b_kept.txt"])
        self.assertEqual(summary["sysmon"], {"11": 3})
        self.assertEqual(summary["sysmon_attributed"], {"11": 1})

    def test_network_dns_and_files(self):
        b = self.base
        tmp_file = r"C:\Users\analyst\AppData\Local\Temp\ADAPTTest_hostmon_b.tmp"
        summary = self.run_events([
            net(b + 1, ROOT, "203.0.113.50", 443),
            net(b + 2, OTHER, "198.51.100.7", 80, image=OTHER_IMAGE),
            dns(b + 3, ROOT, DOMAIN, "0", "type:  5 cdn." + DOMAIN + ";::ffff:203.0.113.50;"),
            dns(b + 4, ROOT, ("nx." + DOMAIN).upper(), "9003", "-"),
            dns(b + 5, OTHER, "other.adapttest-hostmon-b.top", image=OTHER_IMAGE),
            file_event(11, b + 6, ROOT, DROPPED),
            file_event(11, b + 7, OTHER, r"C:\Users\Public\ADAPTTest_hostmon_b_other.txt", image=OTHER_IMAGE),
            file_event(26, b + 8, ROOT, tmp_file, IsExecutable="true",
                       Hashes="SHA1=" + "AA" * 20 + ",MD5=" + "BB" * 16 + ",SHA256=" + "CC" * 32),
        ])
        self.assertEqual(summary["sysmon"], {"3": 2, "11": 2, "22": 3, "26": 1})
        self.assertEqual(summary["sysmon_attributed"], {"3": 1, "11": 1, "22": 2, "26": 1})
        self.assertEqual(len(self.report.network.connections), 1)
        conn = self.report.network.connections[0]
        self.assertEqual((conn.protocol, conn.dst_ip, conn.dst_port, conn.src_ip, conn.src_port, conn.state),
                         ("tcp", "203.0.113.50", 443, "10.0.0.5", 49712, "outbound"))
        self.assertEqual((conn.pid, conn.process, conn.source, conn.attributed, conn.whitelisted),
                         (ROOT, "powershell.exe", "sysmon", True, False))
        self.assertEqual(conn.first_seen, ts_to_iso(b + 1))
        records = {d.query: d for d in self.report.network.dns}
        self.assertEqual(set(records), {DOMAIN, "nx." + DOMAIN})
        ok, nx = records[DOMAIN], records["nx." + DOMAIN]
        self.assertEqual(ok.answers, ["cdn." + DOMAIN, "203.0.113.50"])
        self.assertEqual((ok.rcode, ok.qtype, ok.pid, ok.process, ok.attributed), ("NOERROR", "A", ROOT,
                                                                                   "powershell.exe", True))
        self.assertEqual(ok.sources, ["sysmon"])
        self.assertEqual((nx.rcode, nx.answers), ("NXDOMAIN", []))
        files = {f.path: f for f in self.report.files}
        self.assertEqual(set(files), {DROPPED, tmp_file})
        self.assertEqual((files[DROPPED].action, files[DROPPED].attributed, files[DROPPED].process),
                         ("created", True, "powershell.exe"))
        deleted = files[tmp_file]
        self.assertEqual(deleted.action, "deleted")
        self.assertEqual((deleted.sha256, deleted.md5, deleted.sha1), ("cc" * 32, "bb" * 16, "aa" * 20))
        self.assertTrue(deleted.is_executable)

    def test_registry_events_are_normalised(self):
        b = self.base
        summary = self.run_events([
            reg_event(13, b + 1, ROOT, "SetValue", HKU_USER + "\\" + RUN_KEY + r"\ADAPTTest_hostmon_b", Details=DROPPED),
            reg_event(13, b + 2, ROOT, "SetValue", HKU_USER + r"\Software\ADAPTTest_hostmon_b\Counter",
                      Details="DWORD (0x0000002a)"),
            reg_event(12, b + 3, ROOT, "CreateKey", HKU_USER + r"_Classes\CLSID\{ADAPTTEST-0000}"),
            reg_event(12, b + 4, ROOT, "DeleteValue", r"HKLM\SOFTWARE\ADAPTTest_hostmon_b\Old"),
            reg_event(12, b + 5, ROOT, "DeleteKey", r"HKLM\SOFTWARE\ADAPTTest_hostmon_b\Gone"),
            reg_event(14, b + 6, ROOT, "RenameKey", HKU_USER + r"\Software\ADAPTTest_hostmon_b\A",
                      NewName=HKU_USER + r"\Software\ADAPTTest_hostmon_b\B"),
        ])
        self.assertEqual(summary["sysmon_attributed"], {"12": 3, "13": 2, "14": 1})
        got = [(r.action, r.key, r.value_name, r.data, r.data_type, r.new_name) for r in self.report.registry]
        self.assertEqual(got, [
            ("value_set", "HKCU\\" + RUN_KEY, "ADAPTTest_hostmon_b", DROPPED, "", ""),
            ("value_set", r"HKCU\Software\ADAPTTest_hostmon_b", "Counter", "42", "REG_DWORD", ""),
            ("key_created", r"HKCU\Software\Classes\CLSID\{ADAPTTEST-0000}", "", "", "", ""),
            ("value_deleted", r"HKLM\SOFTWARE\ADAPTTest_hostmon_b", "Old", "", "", ""),
            ("key_deleted", r"HKLM\SOFTWARE\ADAPTTest_hostmon_b\Gone", "", "", "", ""),
            ("renamed", r"HKCU\Software\ADAPTTest_hostmon_b\A", "", "", "", r"HKCU\Software\ADAPTTest_hostmon_b\B"),
        ])
        self.assertTrue(all(r.attributed and r.pid == ROOT and r.process == "powershell.exe" and r.source == "sysmon"
                            for r in self.report.registry))

    def test_unattributed_events_only_with_option(self):
        b = self.base
        xmls = [sysmon_process(b + 1, OTHER, 999, OTHER_IMAGE, "notepad.exe"),
                net(b + 2, OTHER, "198.51.100.7", 80, image=OTHER_IMAGE),
                file_event(11, b + 3, OTHER, r"C:\Users\Public\ADAPTTest_hostmon_b_other.txt", image=OTHER_IMAGE),
                reg_event(13, b + 4, OTHER, "SetValue", HKU_USER + r"\Software\ADAPTTest_hostmon_b\Other",
                          image=OTHER_IMAGE, Details="x"),
                dns(b + 5, OTHER, "other.adapttest-hostmon-b.top", image=OTHER_IMAGE)]
        summary = self.run_events(xmls)
        r = self.report
        self.assertEqual((r.processes, r.network.connections, r.files, r.registry, r.network.dns, r.commands),
                         ([], [], [], [], [], []))
        self.assertEqual(summary["attributed"], {})
        self.assertEqual(summary["sysmon"], {"1": 1, "3": 1, "11": 1, "13": 1, "22": 1})

        report2 = AnalysisReport(sample=Sample(path=STAGED, name="ADAPTTest_hostmon_b.ps1"))
        summary2 = self.run_events(xmls, report=report2, include_unattributed=True)
        self.assertEqual(len(report2.processes), 1)
        self.assertFalse(report2.processes[0].in_tree)
        records = report2.network.connections + report2.files + report2.registry + report2.network.dns
        self.assertEqual(len(records), 4)
        self.assertTrue(all(rec.attributed is False for rec in records))
        self.assertEqual(report2.commands, [])
        self.assertEqual(summary2["attributed"], {})
        self.assertEqual(summary2["extracts"], {})

    def test_injection_and_tampering_findings(self):
        b = self.base
        rt = dict(SourceProcessGuid=guid(ROOT), SourceProcessId=ROOT, SourceImage=PS_IMAGE, NewThreadId=4321,
                  SourceUser=ACCOUNT, TargetUser=ACCOUNT)
        self.run_events([
            sysmon(8, b + 1, TargetProcessGuid=guid(OTHER), TargetProcessId=OTHER, TargetImage=OTHER_IMAGE,
                   StartAddress="0x000001F2A3B40000", StartModule="-", StartFunction="-", **rt),
            sysmon(8, b + 2, TargetProcessGuid=guid(OTHER), TargetProcessId=OTHER, TargetImage=OTHER_IMAGE,
                   StartAddress="0x00007FFA1B2C3D40", StartModule=r"C:\Windows\System32\KERNELBASE.dll",
                   StartFunction="CtrlRoutine", **rt),
            sysmon(8, b + 3, TargetProcessGuid=guid(ROOT), TargetProcessId=ROOT, TargetImage=PS_IMAGE,
                   StartAddress="0x1", StartModule="-", StartFunction="-", **rt),
            sysmon(10, b + 4, SourceProcessGUID=guid(ROOT), SourceProcessId=ROOT, SourceThreadId=1, SourceImage=PS_IMAGE,
                   TargetProcessGUID=guid(LSASS), TargetProcessId=LSASS, TargetImage=LSASS_IMAGE,
                   GrantedAccess="0x1FFFFF", CallTrace="C:\\Windows\\SYSTEM32\\ntdll.dll+9d4c4"),
            sysmon(10, b + 5, SourceProcessGUID=guid(ROOT), SourceProcessId=ROOT, SourceThreadId=1, SourceImage=PS_IMAGE,
                   TargetProcessGUID=guid(OTHER), TargetProcessId=OTHER, TargetImage=OTHER_IMAGE,
                   GrantedAccess="0x1F3A", CallTrace="-"),
            sysmon(25, b + 6, ProcessGuid=guid(ROOT), ProcessId=ROOT, Image=PS_IMAGE, Type="Image is replaced",
                   User=ACCOUNT),
        ])
        findings = {f.id: f for f in self.report.findings}
        self.assertEqual(set(findings), {"DYN-eventlogs-remote-thread", "DYN-eventlogs-lsass-access",
                                         "DYN-eventlogs-process-access", "DYN-eventlogs-sysmon-tamper"})
        remote = findings["DYN-eventlogs-remote-thread"]
        self.assertEqual((remote.severity, remote.mitre, len(remote.evidence)), (8, ["T1055"], 1))
        self.assertIn("unbacked memory", remote.evidence[0])
        self.assertIn("(PID %d) created a thread in %s (PID %d)" % (ROOT, OTHER_IMAGE, OTHER), remote.evidence[0])
        self.assertNotIn("-!-", remote.evidence[0])
        lsass = findings["DYN-eventlogs-lsass-access"]
        self.assertEqual((lsass.severity, lsass.mitre), (9, ["T1003.001"]))
        self.assertIn("0x1FFFFF", lsass.evidence[0])
        access = findings["DYN-eventlogs-process-access"]
        self.assertEqual(access.severity, 6)
        self.assertIn("0x1F3A", access.evidence[0])
        self.assertEqual(findings["DYN-eventlogs-sysmon-tamper"].mitre, ["T1055", "T1055.012"])
        self.assertTrue(all(f.source == "dynamic:eventlogs" for f in self.report.findings))
        self.assertEqual(self.mapper.finish()["added"]["findings"], 4)

    def test_no_findings_for_benign_or_foreign_access(self):
        b = self.base
        tracker = FakeTracker([ROOT, CHILD], {ROOT: PS_IMAGE, CHILD: CMD_IMAGE})
        summary = self.run_events([
            sysmon(8, b + 1, SourceProcessGuid=guid(OTHER), SourceProcessId=OTHER, SourceImage=OTHER_IMAGE,
                   TargetProcessGuid=guid(ROOT), TargetProcessId=ROOT, TargetImage=PS_IMAGE,
                   StartAddress="0x1", StartModule="-", StartFunction="-"),
            sysmon(10, b + 2, SourceProcessGUID=guid(ROOT), SourceProcessId=ROOT, SourceImage=PS_IMAGE,
                   TargetProcessGUID=guid(LSASS), TargetProcessId=LSASS, TargetImage=LSASS_IMAGE,
                   GrantedAccess="0x1000"),
            sysmon(10, b + 3, SourceProcessGUID=guid(ROOT), SourceProcessId=ROOT, SourceImage=PS_IMAGE,
                   TargetProcessGUID=guid(CHILD), TargetProcessId=CHILD, TargetImage=CMD_IMAGE,
                   GrantedAccess="0x1FFFFF"),
            sysmon(25, b + 4, ProcessGuid=guid(OTHER), ProcessId=OTHER, Image=OTHER_IMAGE, Type="Image is replaced"),
        ], tracker=tracker)
        self.assertEqual(self.report.findings, [])
        self.assertEqual(summary["sysmon_attributed"], {"10": 2})

    def test_pipe_iocs(self):
        b = self.base
        self.run_events([
            sysmon(17, b + 1, EventType="CreatePipe", ProcessGuid=guid(ROOT), ProcessId=ROOT,
                   PipeName="\\ADAPTTest_hostmon_b_pipe", Image=PS_IMAGE, User=ACCOUNT),
            sysmon(18, b + 2, EventType="ConnectPipe", ProcessGuid=guid(ROOT), ProcessId=ROOT,
                   PipeName="\\PSHost.134083423423.4242.DefaultAppDomain.powershell", Image=PS_IMAGE, User=ACCOUNT),
            sysmon(17, b + 3, EventType="CreatePipe", ProcessGuid=guid(OTHER), ProcessId=OTHER,
                   PipeName="\\ADAPTTest_hostmon_b_foreign", Image=OTHER_IMAGE, User=ACCOUNT),
            sysmon(17, b + 4, EventType="CreatePipe", ProcessGuid=guid(ROOT), ProcessId=ROOT,
                   PipeName="<Anonymous Pipe>", Image=PS_IMAGE, User=ACCOUNT),
        ])
        pipes = {i.value: i for i in self.report.iocs if i.type == "pipe"}
        self.assertEqual(set(pipes), {"\\ADAPTTest_hostmon_b_pipe",
                                      "\\PSHost.134083423423.4242.DefaultAppDomain.powershell"})
        own = pipes["\\ADAPTTest_hostmon_b_pipe"]
        self.assertEqual((own.confidence, own.whitelisted, own.sources), ("high", False, ["dynamic:eventlogs"]))
        self.assertEqual(own.context, "created by powershell.exe (PID %d)" % ROOT)
        host = pipes["\\PSHost.134083423423.4242.DefaultAppDomain.powershell"]
        self.assertEqual((host.confidence, host.whitelisted), ("medium", True))

    def test_handler_error_is_contained(self):
        b = self.base
        mapper = self.make_mapper()

        def broken(_ev):
            raise ValueError("ADAPTTest broken record")

        mapper._handlers[(SYSMON, 3)] = broken
        summary = self.run_events([net(b + 1, ROOT, "203.0.113.50", 443), file_event(11, b + 2, ROOT, DROPPED)],
                                  mapper=mapper)
        self.assertEqual(len(summary["errors"]), 1)
        self.assertTrue(summary["errors"][0].startswith(SYSMON + " event 3 (record "), summary["errors"])
        self.assertIn("ValueError: ADAPTTest broken record", summary["errors"][0])
        self.assertEqual([f.path for f in self.report.files], [DROPPED])
        self.assertEqual(summary["sysmon"], {"3": 1, "11": 1})
        self.assertEqual(summary["sysmon_attributed"], {"11": 1})
        self.assertIs(mapper.finish(), summary)

    def test_caps_on_commands_and_extracts(self):
        b = self.base
        xmls = [sysmon_process(b + i, 8000 + i, ROOT, CMD_IMAGE, f"cmd.exe /c echo ADAPTTest_hostmon_b {i}")
                for i in range(1, 6)]
        summary = self.run_events(xmls, max_commands=2, max_extract=3)
        self.assertEqual(len(self.report.processes), 5)
        self.assertEqual(len(self.report.commands), 2)
        self.assertEqual(summary["commands_dropped"], 3)
        self.assertEqual(summary["added"]["commands"], 2)
        self.assertEqual(len(summary["extracts"][SYSMON]), 3)

    def test_unknown_channel_is_attributed_by_writer_pid(self):
        b = self.base
        custom = "ADAPTTest-Custom/Operational"
        summary = self.run_events([
            event_xml(custom, "ADAPTTest-Provider", 1, b + 1, {"Message": "hello"}, exec_pid=ROOT),
            event_xml(custom, "ADAPTTest-Provider", 1, b + 2, {"Message": "other"}, exec_pid=OTHER),
        ])
        self.assertEqual(summary["counts"], {custom: {"1": 2}})
        self.assertEqual(summary["attributed"], {custom: 1})
        self.assertEqual(len(summary["extracts"][custom]), 1)
        item = summary["extracts"][custom][0]
        self.assertEqual((item["pid"], item["event_id"], item["attributed"], item["fields"]),
                         (ROOT, 1, True, {"Message": "hello"}))


class PowerShellMappingTests(MapperTestBase):
    def test_scriptblock_reassembly_and_filters(self):
        b = self.base
        part1 = "$adapt = 'ADAPTTest_hostmon_b part one'\n"
        part2 = "Write-Output $adapt  # ADAPTTest_hostmon_b part two\n"
        module = (r"C:\Windows\system32\WindowsPowerShell\v1.0\Modules\Microsoft.PowerShell.Utility"
                  r"\Microsoft.PowerShell.Utility.psm1")
        summary = self.run_events([
            ps4104(b + 5, ROOT, part1, sb_id(1), 1, 2, level=3),
            ps4104(b + 4, ROOT, part2, sb_id(1), 2, 2, level=3),
            ps4104(b + 6, ROOT, "function Get-ADAPTTestNoise { 1 }", sb_id(2), path=module),
            ps4104(b + 7, ROOT, "prompt", sb_id(3)),
            ps4104(b + 8, OTHER, "Get-Date", sb_id(4)),
        ])
        cmds = [c for c in self.report.commands if c.kind == "powershell_scriptblock"]
        self.assertEqual(len(cmds), 1)
        cmd = cmds[0]
        self.assertEqual(cmd.command, (part1 + part2).strip())
        self.assertEqual((cmd.pid, cmd.interpreter, cmd.source, cmd.tags),
                         (ROOT, "powershell.exe", "eventlog:powershell", ["auto_logged"]))
        self.assertEqual(cmd.timestamp, ts_to_iso(b + 4))
        ps = summary["powershell"]
        self.assertEqual((ps["total"], ps["attributed"]), (4, 1))
        self.assertEqual(ps["skipped"], {"system_module": 1, "noise": 1, "empty": 0})
        self.assertEqual(len(ps["scriptblocks"]), 1)
        listed = ps["scriptblocks"][0]
        self.assertEqual((listed["parts"], listed["total_parts"], listed["level"], listed["attributed"], listed["pid"]),
                         (2, 2, 3, True, ROOT))
        self.assertEqual(listed["script_block_id"], sb_id(1).strip("{}"))
        self.assertEqual(summary["attributed"], {POWERSHELL: 4})

    def test_incomplete_block_and_staged_path_attribution(self):
        b = self.base
        summary = self.run_events([
            ps4104(b + 1, ROOT, "Write-Output 'ADAPTTest_hostmon_b first third'", sb_id(5), 1, 3),
            ps4104(b + 2, OTHER, "Write-Output 'ADAPTTest_hostmon_b staged'", sb_id(6), path=STAGED),
        ])
        cmds = {c.pid: c for c in self.report.commands if c.kind == "powershell_scriptblock"}
        self.assertEqual(set(cmds), {ROOT, OTHER})
        self.assertEqual(cmds[ROOT].tags, ["scriptblock_logging", "incomplete"])
        self.assertEqual((cmds[OTHER].interpreter, cmds[OTHER].tags), ("powershell.exe", ["scriptblock_logging"]))
        self.assertEqual(summary["powershell"]["attributed"], 2)
        self.assertEqual(len(summary["powershell"]["scriptblocks"]), 2)

    def test_module_logging(self):
        b = self.base
        payload = ('CommandInvocation(Invoke-WebRequest): "Invoke-WebRequest"\r\n'
                   'ParameterBinding(Invoke-WebRequest): name="Uri"; value="http://adapttest-hostmon-b.top/a"\r\n')
        summary = self.run_events([
            ps4103(b + 1, ROOT, "Invoke-WebRequest", payload),
            ps4103(b + 2, ROOT, "Out-Default", 'CommandInvocation(Out-Default): "Out-Default"'),
            ps4103(b + 3, OTHER, "Invoke-WebRequest", payload.replace("/a", "/other")),
        ])
        self.assertEqual(len(self.report.commands), 1)
        cmd = self.report.commands[0]
        self.assertEqual(cmd.command, "Invoke-WebRequest -Uri http://adapttest-hostmon-b.top/a")
        self.assertEqual((cmd.kind, cmd.pid, cmd.interpreter, cmd.source, cmd.tags),
                         ("powershell_scriptblock", ROOT, "powershell.exe", "eventlog:powershell", ["module_logging"]))
        self.assertEqual(summary["attributed"], {POWERSHELL: 2})

    def test_engine_events_by_pid_and_staged_path(self):
        b = self.base
        staged_app = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "' + STAGED + '"'
        summary = self.run_events([
            ps_engine(b + 3, staged_app),
            ps_engine(b + 4, "powershell.exe -NoProfile -Command Get-Date", event_id=600, exec_pid=ROOT),
            ps_engine(b + 5, "powershell.exe -Command ADAPTTest_unrelated"),
            ps_engine(b - 30, 'powershell.exe -File "' + STAGED + '" -Old'),
        ])
        cmds = {c.command: c for c in self.report.commands}
        self.assertEqual(set(cmds), {staged_app, "powershell.exe -NoProfile -Command Get-Date"})
        staged = cmds[staged_app]
        self.assertEqual((staged.kind, staged.pid, staged.interpreter, staged.source, staged.tags),
                         ("process", 0, "powershell.exe", "eventlog:windows_powershell",
                          ["powershell_engine", "matched_staged_path"]))
        by_pid = cmds["powershell.exe -NoProfile -Command Get-Date"]
        self.assertEqual((by_pid.pid, by_pid.tags), (ROOT, ["powershell_engine"]))
        extracts = summary["extracts"][WINDOWS_POWERSHELL]
        self.assertEqual(len(extracts), 2)
        self.assertEqual(extracts[0]["fields"]["HostApplication"], staged_app)
        self.assertEqual(extracts[0]["fields"]["HostName"], "ConsoleHost")
        self.assertNotIn("Data0", extracts[0]["fields"])
        self.assertEqual(summary["attributed"], {WINDOWS_POWERSHELL: 2})


class SecuritySystemMappingTests(MapperTestBase):
    def test_security_process_creation(self):
        b = self.base
        summary = self.run_events([
            sec4688(b + 2, CHILD, ROOT, CMD_IMAGE, "cmd.exe /c echo ADAPTTest_hostmon_b"),
            sec4688(b + 3, 9999, OTHER, CMD_IMAGE, "cmd.exe /c echo unrelated", parent=OTHER_IMAGE),
        ])
        self.assertEqual(len(self.report.processes), 1)
        proc = self.report.processes[0]
        self.assertEqual((proc.pid, proc.ppid, proc.user, proc.integrity, proc.in_tree, proc.sources),
                         (CHILD, ROOT, ACCOUNT, "Medium", True, ["eventlog:security"]))
        self.assertEqual(proc.parent_image, PS_IMAGE)
        self.assertEqual(len(self.report.commands), 1)
        cmd = self.report.commands[0]
        self.assertEqual((cmd.command, cmd.kind, cmd.pid, cmd.interpreter, cmd.source, cmd.tags),
                         ("cmd.exe /c echo ADAPTTest_hostmon_b", "process", CHILD, "cmd.exe", "eventlog:security",
                          ["security_4688"]))
        self.assertEqual(summary["expanded_pids"], [CHILD])
        self.assertEqual(summary["attributed"], {SECURITY: 1})

    def test_services_and_scheduled_tasks(self):
        b = self.base
        svc_image = r"C:\Users\Public\ADAPTTest_hostmon_b_svc.exe"
        svc4697_image = r"C:\Users\Public\ADAPTTest_hostmon_b_4697.exe"
        staged_cmd = 'powershell.exe -ExecutionPolicy Bypass -File "' + STAGED + '"'
        summary = self.run_events([
            svc7045(b + 3, "ADAPTTest_hostmon_b_svc", svc_image),
            svc7045(b + 4, "ADAPTTest_hostmon_b_staged", staged_cmd),
            svc7045(b + 5, "MpKsl1a2b3c4d",
                    r"C:\ProgramData\Microsoft\Windows Defender\Definition Updates\{ADAPTTEST}\MpKslDrv.sys"),
            svc7045(b - 30, "ADAPTTest_hostmon_b_old", svc_image),
            svc7045(b + 6, "ADAPTTest_hostmon_b_fake", svc_image, provider="ADAPTTest-Fake-Provider"),
            sec4697(b + 7, "ADAPTTest_hostmon_b_svc4697", svc4697_image, ROOT),
            task106(b + 6, r"\ADAPTTest_hostmon_b_task"),
            task200(b + 7, r"\ADAPTTest_hostmon_b_task", DROPPED),
            sec4698(b + 8, r"\ADAPTTest_hostmon_b_task2", DROPPED, "-silent", ROOT),
            task106(b + 9, r"\Microsoft\Windows\UpdateOrchestrator\Schedule Scan"),
            task106(b - 30, r"\ADAPTTest_hostmon_b_oldtask"),
        ])
        services = {i.value: i for i in self.report.iocs if i.type == "service"}
        self.assertEqual(set(services), {"ADAPTTest_hostmon_b_svc", "ADAPTTest_hostmon_b_staged", "MpKsl1a2b3c4d",
                                         "ADAPTTest_hostmon_b_svc4697"})
        plain_ioc = services["ADAPTTest_hostmon_b_svc"]
        self.assertEqual((plain_ioc.confidence, plain_ioc.whitelisted, plain_ioc.sources),
                         ("medium", False, ["dynamic:eventlogs"]))
        self.assertIn("demand start", plain_ioc.context)
        self.assertEqual(services["ADAPTTest_hostmon_b_staged"].confidence, "high")
        self.assertEqual(services["ADAPTTest_hostmon_b_svc4697"].confidence, "high")
        self.assertEqual((services["MpKsl1a2b3c4d"].confidence, services["MpKsl1a2b3c4d"].whitelisted), ("low", True))
        svc_cmds = {c.command: c for c in self.report.commands if c.kind == "service"}
        self.assertEqual(set(svc_cmds), {svc_image, staged_cmd, svc4697_image})
        plain = svc_cmds[svc_image]
        self.assertEqual((plain.source, plain.interpreter, plain.pid, plain.tags),
                         ("eventlog:system", "services.exe", 0, ["service_install", "service:ADAPTTest_hostmon_b_svc"]))
        self.assertEqual((svc_cmds[svc4697_image].source, svc_cmds[svc4697_image].pid), ("eventlog:security", ROOT))

        tasks = {i.value: i for i in self.report.iocs if i.type == "scheduled_task"}
        self.assertEqual(set(tasks), {r"\ADAPTTest_hostmon_b_task", r"\ADAPTTest_hostmon_b_task2"})
        task = tasks[r"\ADAPTTest_hostmon_b_task"]
        self.assertEqual(task.confidence, "medium")
        self.assertIn("for " + ACCOUNT, task.context)
        self.assertIn(DROPPED, task.context)
        self.assertEqual(tasks[r"\ADAPTTest_hostmon_b_task2"].confidence, "high")
        task_cmds = {c.command: c for c in self.report.commands if c.kind == "scheduled_task"}
        self.assertEqual(set(task_cmds), {DROPPED, DROPPED + " -silent"})
        first = task_cmds[DROPPED]
        self.assertEqual((first.source, first.pid, first.interpreter), ("eventlog:taskscheduler", 0, "Task Scheduler"))
        self.assertEqual(first.tags, ["scheduled_task", "task:" + r"\ADAPTTest_hostmon_b_task"])
        second = task_cmds[DROPPED + " -silent"]
        self.assertEqual((second.pid, second.source), (ROOT, "eventlog:security"))
        self.assertIn("task:" + r"\ADAPTTest_hostmon_b_task2", second.tags)
        self.assertEqual(summary["attributed"], {SECURITY: 2})

    def test_defender_detection_and_log_cleared(self):
        b = self.base
        summary = self.run_events([
            defender(1116, b + 5),
            defender(1117, b + 9, action="Quarantine"),
            log_cleared(SYSTEM, 104, b + 6, cleared="Application"),
            log_cleared(SECURITY, 1102, b + 7),
            log_cleared(SYSTEM, 104, b + 8, cleared="Setup", provider="ADAPTTest-Fake-Provider"),
        ])
        findings = {f.id: f for f in self.report.findings}
        self.assertEqual(set(findings), {"DYN-eventlogs-defender-detection", "DYN-eventlogs-log-cleared"})
        det = findings["DYN-eventlogs-defender-detection"]
        self.assertEqual((det.severity, det.source, len(det.evidence)), (8, "dynamic:eventlogs", 2))
        self.assertTrue(det.evidence[0].startswith("HackTool:Win32/ADAPTTest_hostmon_b (Severe, Tool) detected: "))
        self.assertIn(DROPPED, det.evidence[0])
        self.assertNotIn("Not Applicable", det.evidence[0])
        self.assertNotIn("Unknown", det.evidence[0])
        self.assertIn(" remediation: ", det.evidence[1])
        self.assertTrue(det.evidence[1].endswith("[Quarantine]"))
        cleared = findings["DYN-eventlogs-log-cleared"]
        self.assertEqual((cleared.severity, cleared.mitre, len(cleared.evidence)), (8, ["T1070.001"], 2))
        self.assertTrue(any(e.startswith("Application log cleared by " + ACCOUNT) for e in cleared.evidence))
        self.assertTrue(any(e.startswith("Security log cleared by " + ACCOUNT) for e in cleared.evidence))
        self.assertFalse(any("Setup" in e for e in cleared.evidence))
        self.assertEqual(summary["added"]["findings"], 2)


# ----------------------------------------------------------------------------- plugin
class EventLogPluginTests(unittest.TestCase):
    def make(self, tracker, overrides=None):
        tmp = temp_dir(self)
        ctx = make_ctx(tmp, tracker, overrides)
        ctx.environment.user_sid = USER_SID
        ctx.environment.is_admin = False
        base = float(int(time.time()) - 30)
        ctx.execution.monitor_start = base
        ctx.execution.launch_time = base
        plugin = EventLogMonitor(ctx.config)
        return ctx, plugin, base

    def run_plugin(self, ctx, plugin, results):
        calls: list = []
        plugin.query_func = fake_query(results, calls)
        ok, why = plugin.check_available(ctx)
        self.assertTrue(ok, why)
        plugin.start(ctx)
        plugin.collect(ctx)
        return calls, ctx.report.dynamic["eventlogs"]

    def test_collect_maps_channels_and_summarises_unreadable_ones(self):
        ctx, plugin, b = self.make(FakeTracker([ROOT], {ROOT: PS_IMAGE}))
        ctx.execution.root_pid = ROOT
        staged_app = 'powershell.exe -ExecutionPolicy Bypass -File "' + ctx.report.sample.path + '"'
        sysmon_events = [
            sysmon_process(b + 1, CHILD, ROOT, CMD_IMAGE, "cmd.exe /c ADAPTTest_hostmon_b"),
            net(b + 2, CHILD, "203.0.113.50", 443, image=CMD_IMAGE),
            net(b + 3, OTHER, "198.51.100.7", 80, image=OTHER_IMAGE),
            file_event(11, b + 4, ROOT, DROPPED),
            reg_event(13, b + 5, ROOT, "SetValue", HKU_USER + "\\" + RUN_KEY + r"\ADAPTTest_hostmon_b", Details=DROPPED),
            reg_event(13, b + 6, CHILD, "SetValue", HKU_USER + r"\Software\ADAPTTest_hostmon_b\Flag",
                      image=CMD_IMAGE, Details="DWORD (0x00000001)"),
            dns(b + 7, ROOT, DOMAIN, "0", "::ffff:203.0.113.50;"),
            dns(b + 8, OTHER, "other.adapttest-hostmon-b.top", image=OTHER_IMAGE),
            file_event(11, b - 120, ROOT, r"C:\Users\Public\ADAPTTest_hostmon_b_outside.txt"),   # outside the window
            sysmon(7, b + 9, ProcessGuid=guid(ROOT), ProcessId=ROOT, Image=PS_IMAGE,
                   ImageLoaded=r"C:\Windows\System32\amsi.dll"),                                  # not requested
            "<Event><System><EventID>1</EventID>",                                                 # broken record
        ]
        ps_events = [ps4104(b + 10, ROOT, "Add-Type -TypeDefinition 'public class ADAPTTest_hostmon_b {}'\n",
                            sb_id(7), 1, 2, level=3),
                     ps4104(b + 10.5, ROOT, "Write-Output ADAPTTest_hostmon_b", sb_id(7), 2, 2, level=3),
                     ps4104(b + 11, OTHER, "Get-Date", sb_id(8))]
        results = {
            SYSMON: ChannelResult(SYSMON, readable=True, enabled=True, events=sysmon_events),
            POWERSHELL: ChannelResult(POWERSHELL, readable=True, enabled=True, events=ps_events),
            WINDOWS_POWERSHELL: ChannelResult(WINDOWS_POWERSHELL, readable=True, enabled=True,
                                              events=[ps_engine(b + 12, staged_app)]),
            SECURITY: ChannelResult(SECURITY, readable=False, error=describe_error(5), error_code=5),
            DNS_CLIENT: ChannelResult(DNS_CLIENT, readable=True, enabled=False),
        }
        calls, ev = self.run_plugin(ctx, plugin, results)

        self.assertEqual([c[0] for c in calls], DEFAULT_CHANNELS)
        self.assertEqual(calls[0][1], _evtmap.channel_event_ids(SYSMON))
        self.assertNotIn(7, calls[0][1])
        self.assertAlmostEqual(calls[0][2], b - 2, places=3)
        self.assertGreater(calls[0][3], b + 30)
        self.assertEqual(calls[0][4], 5000)
        self.assertFalse(calls[0][5]())
        channels = ev["channels"]
        self.assertEqual(channels[SYSMON], {"readable": True, "events": 8, "error": "", "unparsed": 1,
                                            "enabled": True, "attributed": 6})
        self.assertEqual((channels[POWERSHELL]["events"], channels[POWERSHELL]["attributed"]), (3, 2))
        self.assertEqual(channels[SECURITY], {"readable": False, "events": 0,
                                              "error": "access denied (administrator rights required)",
                                              "attributed": 0})
        self.assertEqual(channels[SYSTEM], {"readable": True, "events": 0, "error": "", "enabled": True,
                                            "attributed": 0})
        self.assertFalse(channels[DNS_CLIENT]["enabled"])
        self.assertEqual(ev["sysmon"], {"1": 1, "3": 2, "11": 1, "13": 2, "22": 2})
        self.assertEqual(ev["sysmon_attributed"], {"1": 1, "3": 1, "11": 1, "13": 2, "22": 1})
        self.assertEqual(len(ctx.report.warnings), 1, ctx.report.warnings)
        warning = ctx.report.warnings[0]
        self.assertIn("1 of 10", warning)
        self.assertIn("Security (access denied)", warning)
        self.assertIn("Run ADAPT as administrator", warning)
        self.assertTrue(any(DNS_CLIENT in n and "wevtutil sl" in n for n in ev["notes"]), ev["notes"])
        blocks = [c for c in ctx.report.commands if c.kind == "powershell_scriptblock"]
        self.assertEqual(len(blocks), 1)
        self.assertEqual((blocks[0].pid, blocks[0].tags, blocks[0].source), (ROOT, ["auto_logged"],
                                                                             "eventlog:powershell"))
        self.assertIn("public class ADAPTTest_hostmon_b", blocks[0].command)
        self.assertEqual({c.command for c in ctx.report.commands if c.kind == "process"},
                         {"cmd.exe /c ADAPTTest_hostmon_b", staged_app})
        self.assertEqual({r.key for r in ctx.report.registry},
                         {"HKCU\\" + RUN_KEY, r"HKCU\Software\ADAPTTest_hostmon_b"})
        self.assertEqual([c.dst_ip for c in ctx.report.network.connections], ["203.0.113.50"])
        self.assertEqual([d.query for d in ctx.report.network.dns], [DOMAIN])
        self.assertEqual(ev["expanded_pids"], [CHILD])
        self.assertEqual(ev["errors"], [])
        self.assertEqual(ev["window"]["start"], ts_to_iso(b - 2))
        self.assertEqual(ev["powershell"]["attributed"], 1)
        json.dumps(ev)

    def test_options_channels_image_loads_and_backend_errors(self):
        ctx, plugin, b = self.make(None, {"plugins.eventlogs.channels": ["sysmon", "PowerShell", "bits", "sysmon"],
                                          "plugins.eventlogs.include_image_loads": True})
        ctx.report.processes.append(ProcessInfo(pid=ROOT, image=PS_IMAGE, in_tree=True))
        ctx.report.processes.append(ProcessInfo(pid=OTHER, image=OTHER_IMAGE, in_tree=False))
        results = {
            SYSMON: ChannelResult(SYSMON, readable=True, truncated=True, events=[
                sysmon(7, b + 1, ProcessGuid=guid(ROOT), ProcessId=ROOT, Image=PS_IMAGE,
                       ImageLoaded=r"C:\Windows\System32\amsi.dll")]),
            POWERSHELL: ChannelResult(POWERSHELL, readable=True, events=[
                ps4104(b + 2, ROOT, "Get-ChildItem C:\\ADAPTTest", sb_id(9)),
                ps4104(b + 3, OTHER, "Get-ChildItem C:\\Other", sb_id(10))]),
            BITS: RuntimeError("backend exploded"),
        }
        calls, ev = self.run_plugin(ctx, plugin, results)
        self.assertEqual([c[0] for c in calls], [SYSMON, POWERSHELL, BITS])
        self.assertIn(7, calls[0][1])
        self.assertTrue(ev["channels"][SYSMON]["truncated"])
        self.assertTrue(any("max_events_per_channel" in n for n in ev["notes"]), ev["notes"])
        self.assertEqual((ev["sysmon"], ev["sysmon_attributed"]), ({"7": 1}, {"7": 1}))
        self.assertEqual(ev["channels"][BITS], {"readable": False, "events": 0,
                                                "error": "RuntimeError: backend exploded", "attributed": 0})
        self.assertEqual(len(ctx.report.warnings), 1, ctx.report.warnings)
        self.assertIn("1 of 3", ctx.report.warnings[0])
        self.assertIn(BITS + " (RuntimeError: backend exploded)", ctx.report.warnings[0])
        self.assertNotIn("administrator", ctx.report.warnings[0])
        blocks = [c for c in ctx.report.commands if c.kind == "powershell_scriptblock"]
        self.assertEqual([(c.command, c.pid, c.interpreter, c.tags) for c in blocks],
                         [("Get-ChildItem C:\\ADAPTTest", ROOT, "powershell.exe", ["scriptblock_logging"])])

    def test_cancelled_before_reading(self):
        ctx, plugin, _b = self.make(FakeTracker([ROOT]))
        ctx.cancel.cancel()
        calls, ev = self.run_plugin(ctx, plugin, {})
        self.assertEqual(calls, [])
        self.assertEqual(ev["channels"], {})
        self.assertIn("cancelled before all channels were read", ev["errors"])
        self.assertFalse(any("could not be read" in w for w in ctx.report.warnings))


# ----------------------------------------------------------------------------- live
@unittest.skipUnless(_evtquery.available(), "pywin32 (win32evtlog) is not available")
class LiveEventLogTests(unittest.TestCase):
    def test_missing_channel_is_reported_as_not_found(self):
        now = time.time()
        result = _evtquery.query_events("ADAPTTest-hostmon_b-Missing/Operational", [], now - 60, now)
        self.assertFalse(result.readable)
        self.assertTrue(result.not_found, (result.error_code, result.error))
        self.assertIn("not found", result.error)

    def test_live_auto_logged_scriptblock_is_attributed(self):
        tmp = temp_dir(self)
        tag = f"{MARKER}_{secrets.token_hex(4)}"
        t0 = time.time()
        proc, _line = spawn(powershell(f"Add-Type -TypeDefinition 'public class {tag} {{}}'; Write-Output ready"),
                            "ready", 60)
        self.addCleanup(kill, proc)
        try:
            proc.wait(30)
        except subprocess.TimeoutExpired:
            pass
        found = None
        ev: dict = {}
        for attempt in range(4):
            if attempt:
                time.sleep(1 if attempt == 1 else 2)
            ctx = make_ctx(tmp, FakeTracker([proc.pid], {proc.pid: "powershell.exe"}),
                           {"plugins.eventlogs.channels": [POWERSHELL]})
            ctx.execution.monitor_start = t0
            ctx.execution.launch_time = t0
            plugin = EventLogMonitor(ctx.config)
            ok, why = plugin.check_available(ctx)
            self.assertTrue(ok, why)
            plugin.start(ctx)
            plugin.collect(ctx)
            ev = ctx.report.dynamic["eventlogs"]
            if not ev["channels"][POWERSHELL]["readable"]:
                self.skipTest("PowerShell/Operational is not readable here: " + ev["channels"][POWERSHELL]["error"])
            # Add-Type is logged twice by PowerShell 5.1 without any policy: as a 4104 script block (warning
            # level, "suspicious" auto-logging) and as a 4103 pipeline-execution record (module_logging tag).
            related = [c for c in ctx.report.commands if c.kind == "powershell_scriptblock" and tag in c.command]
            found = next((c for c in related if {"auto_logged", "scriptblock_logging"} & set(c.tags)), None)
            if found is not None:
                break
        if found is None:
            self.skipTest("PowerShell did not log the Add-Type script block (logging disabled by policy?)")
        self.assertEqual(found.pid, proc.pid)
        self.assertEqual(found.source, "eventlog:powershell")
        self.assertIn("Add-Type", found.command)
        for cmd in related:  # every record of this block (4104 and 4103) is attributed to the child
            self.assertEqual(cmd.pid, proc.pid, cmd.tags)
        self.assertGreaterEqual(ev["powershell"]["attributed"], 1)
        self.assertGreaterEqual(ev["channels"][POWERSHELL]["attributed"], 1)
        listed = [b for b in ev["powershell"]["scriptblocks"] if tag in b["text"]]
        self.assertTrue(listed and listed[0]["attributed"], listed)


if __name__ == "__main__":
    unittest.main()
