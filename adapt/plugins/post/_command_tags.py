"""Command-line tag dictionary and interpreter detection (helper, not a plugin).

``TAGS`` maps a tag name to a case-insensitive regular expression that is applied to
``command + "\\n" + decoded``. Extend the dictionary to add new tags - every
``CommandEvent`` in the report is (re-)tagged by the ``commands`` post-processor.
"""

from __future__ import annotations

import re

from adapt.plugins.post._psdecode import ENC_FLAG_WORD


def _prefixes(word: str, minimum: int) -> str:
    return "|".join(word[:i] for i in range(len(word), minimum - 1, -1))


_D = r"[-/\u2013\u2014\u2015]"                      # PowerShell accepts -, / and Unicode dashes
_ENC = rf"(?:{_prefixes(ENC_FLAG_WORD, 2)}|ec|e)"   # every -EncodedCommand abbreviation
_X = r"(?:\.exe)?"
_A = r"[^\n]*?"                                       # "anything on the same line"

_TAG_PATTERNS: dict[str, str] = {
    "download": (
        rf"Invoke-WebRequest|\biwr\b|Invoke-RestMethod|\birm\b\s|Start-BitsTransfer|Net\.WebClient|WebClient\)"
        rf"|\.Download(?:String|File|Data)(?:Async|TaskAsync)?\b|DownloadString|URLDownloadToFile"
        rf"|Msxml2\.(?:Server)?XMLHTTP|WinHttp\.WinHttpRequest|Microsoft\.XMLHTTP|\bcurl{_X}\s|\bwget{_X}\s"
        rf"|\bbitsadmin{_X}{_A}/(?:transfer|addfile)\b|\bcertutil{_X}{_A}[-/]urlcache\b"
        rf"|\bcertutil{_X}{_A}[-/]verifyctl\b{_A}https?://|\b(?:mshta|regsvr32|rundll32|msiexec|hh|cmstp){_X}{_A}https?://"
        rf"|\bdesktopimgdownldr\b|\bexpand{_X}\s+\\\\"),
    "encoded": (
        rf"(?:powershell|pwsh)(?:_ise)?{_X}\b{_A}\s{_D}{_ENC}(?:\s*:\s*|\s+)[\"']?[A-Za-z0-9+/]{{8,}}"
        rf"|FromBase64String|\bcertutil{_X}{_A}[-/]decode(?:hex)?\b|\[Convert\]::FromBase64|base64\s+-d"),
    "hidden_window": (
        rf"{_D}w[a-z]{{0,10}}\s+[\"']?(?:h(?:i(?:d(?:d(?:e(?:n)?)?)?)?)?|1)\b|WindowStyle\s*=?\s*['\"]?Hidden"
        rf"|CreateNoWindow\s*=\s*\$?true|\bvbHide\b|\.Run\([^\n)]*,\s*0\s*(?:,|\))|\bstart\s+(?:\"[^\"]*\"\s+)?/min\b"),
    "execution_policy_bypass": (
        rf"{_D}(?:ep|ex[a-z]{{0,13}})\s+[\"']?(?:bypass|unrestricted)\b"
        rf"|Set-ExecutionPolicy\s+(?:-ExecutionPolicy\s+)?(?:Bypass|Unrestricted)\b|ExecutionPolicy\s+Bypass"),
    "amsi_bypass": (
        r"\bamsi(?:utils|initfailed|scanbuffer|opensession|context|session)\b|amsi\.dll"
        r"|System\.Management\.Automation\.Am|\[Ref\]\.Assembly\.GetType\([^\n)]*A[\"'+\s]*m[\"'+\s]*s[\"'+\s]*i"),
    "defender_tamper": (
        rf"(?:Set|Add)-MpPreference|Disable(?:RealtimeMonitoring|BehaviorMonitoring|IOAVProtection|ScriptScanning"
        rf"|BlockAtFirstSeen|IntrusionPreventionSystem|PrivacyMode|ArchiveScanning|AntiSpyware|AntiVirus)\b"
        rf"|Exclusion(?:Path|Process|Extension|IpAddress)\b|\bMpCmdRun{_X}{_A}-RemoveDefinitions"
        rf"|Windows Defender\\(?:Exclusions|Real-Time Protection|Features)|\bsc{_X}\s+(?:stop|delete|config)\s+WinDefend"
        rf"|\bnet1?{_X}\s+stop\s+(?:WinDefend|\"?Windows Defender)|Uninstall-WindowsFeature{_A}Windows-Defender"
        rf"|TamperProtection"),
    "shadow_copy_delete": (
        rf"\bvssadmin{_X}{_A}\b(?:delete\s+shadows|resize\s+shadowstorage)\b|\bwmic{_X}{_A}shadowcopy{_A}\bdelete\b"
        rf"|Win32_ShadowCopy{_A}(?:Delete|Remove-(?:Wmi|Cim)\w*)|Get-(?:WmiObject|CimInstance)\s+Win32_ShadowCopy"
        rf"|\bdiskshadow{_X}{_A}delete\s+shadows|\bwbadmin{_X}{_A}delete\s+(?:catalog|systemstatebackup|backup)\b"),
    "recovery_disable": (
        rf"\bbcdedit{_X}{_A}(?:recoveryenabled\s+(?:no|off|false)|bootstatuspolicy\s+ignoreallfailures)"
        rf"|\breagentc{_X}\s+/disable\b|\bwbadmin{_X}{_A}delete\s+catalog\b|Disable-ComputerRestore"
        rf"|\bDisableSR\b|\bDisableConfig\b{_A}SystemRestore|SystemRestore{_A}\bDisable"),
    "persistence_task": (
        rf"\bschtasks{_X}{_A}/create\b|Register-ScheduledTask|New-ScheduledTask(?:Action|Trigger|Principal)?\b"
        rf"|Schedule\.Service|\bat{_X}\s+\d{{1,2}}:\d{{2}}\b|\\Schedule\\TaskCache\\"),
    "persistence_run_key": (
        r"\\CurrentVersion\\(?:Run|RunOnce|RunOnceEx|RunServices|RunServicesOnce)\b(?!\w)"
        r"|\\Policies\\Explorer\\Run\b|\\Winlogon\\?\s*[\"']?\s*(?:/v\s+)?[\"']?(?:Userinit|Shell)\b"
        r"|\\Image File Execution Options\\|\\Start Menu\\Programs\\Startup\\|\bshell:(?:common\s*)?startup\b"
        r"|\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
    "service_install": (
        rf"\bsc{_X}\s+(?:\\\\\S+\s+)?create\b|\bsc{_X}\s+(?:\\\\\S+\s+)?config\b{_A}binpath|New-Service\b"
        rf"|\bInstallUtil{_X}\b|\\CurrentControlSet\\Services\\[^\\\n]+\\ImagePath|CreateService[AW]?\b"),
    "discovery": (
        rf"\b(?:whoami|systeminfo|ipconfig|nltest|netstat|tasklist|quser|qwinsta|nslookup|dsquery|adfind){_X}\b"
        rf"|\bhostname{_X}\s*(?:$|[&|;\"'])|\barp{_X}\s+-a\b|\broute{_X}\s+print\b"
        rf"|\bnet1?{_X}\s+(?:user|group|localgroup|view|share|session|accounts|config|start)\b(?![^\n]*\s/add\b)"
        rf"|\bwmic{_X}{_A}\b(?:computersystem|os\s+get|process\s+(?:list|get)|product\s+get|qfe|useraccount"
        rf"|antivirusproduct|logicaldisk|nicconfig|bios|csproduct)\b"
        rf"|Get-(?:ComputerInfo|NetAdapter|NetIPAddress|NetIPConfiguration|LocalUser|LocalGroup|LocalGroupMember"
        rf"|ADUser|ADComputer|ADDomain|ADGroup|NetTCPConnection|MpComputerStatus|Process|Service|HotFix)\b"
        rf"|SecurityCenter2|AntiVirusProduct|Win32_(?:ComputerSystem|OperatingSystem|Process|BIOS|DiskDrive"
        rf"|LogicalDisk|NetworkAdapterConfiguration|Product|UserAccount)\b|\breg{_X}\s+query\b"
        rf"|\[Environment\]::(?:UserName|MachineName|OSVersion|UserDomainName)|\$env:(?:COMPUTERNAME|USERNAME|USERDOMAIN)"),
    "lolbin": (
        rf"\b(?:mshta|rundll32|regsvr32|certutil|bitsadmin|msbuild|installutil|regasm|regsvcs|cmstp|msiexec|forfiles"
        rf"|wmic|odbcconf|pcalua|mavinject|msxsl|esentutl|extrac32|ieexec|infdefaultinstall|presentationhost"
        rf"|syncappvpublishingserver|msdt|scriptrunner|desktopimgdownldr|xwizard|diskshadow|dnscmd|atbroker"
        rf"|verclsid){_X}\b"
        rf"|\b(?:hh|control|replace|expand|ftp|csc|jsc|vbc|finger|tar|wsl|bash)\.exe\b"),
    "credential_access": (
        rf"mimikatz|sekurlsa|lsadump|kerberos::|\bprocdump(?:64)?{_X}{_A}lsass|comsvcs(?:\.dll)?{_A}MiniDump"
        rf"|\blsass\b{_A}\.dmp|\breg{_X}\s+save\s+(?:hklm|hkey_local_machine)\\(?:sam|security|system)\b"
        rf"|\bntdsutil{_X}\b|\\NTDS\\ntds\.dit|\bcmdkey{_X}\s+/list\b|\bvaultcmd{_X}\b|Get-Credential\b"
        rf"|Invoke-Mimikatz|lazagne|\\Login Data\b|\\Local State\b|key[34]\.db\b|logins\.json\b"
        rf"|\bfindstr{_X}{_A}\bpassword\b|CredEnumerate|Get-StoredCredential|\bpypykatz\b|\brubeus\b"),
    "lateral_movement": (
        rf"\bpsexec(?:64|svc)?{_X}\b|\bpaexec{_X}\b|\bwmic{_X}{_A}/node:|Invoke-Command{_A}-ComputerName"
        rf"|Enter-PSSession|New-PSSession|\bwinrs{_X}\b|\\\\[^\\\s\"']+\\(?:admin|c|ipc)\$"
        rf"|\bnet1?{_X}\s+use\s+\\\\|Invoke-WmiMethod{_A}-ComputerName|\bschtasks{_X}{_A}\s/s\s+\S"
        rf"|\bsc{_X}\s+\\\\|\bmstsc{_X}\b|Copy-Item{_A}\\\\[^\\\s]+\\[a-z]\$"),
    "log_clear": (
        rf"\bwevtutil{_X}\s+(?:cl|clear-log)\b|Clear-EventLog|Remove-EventLog|Limit-EventLog|Clear-WinEvent"
        rf"|\bfsutil{_X}\s+usn\s+deletejournal\b|EventLogSession\]{_A}ClearLog|\bauditpol{_X}{_A}/clear\b"
        rf"|\bwevtutil{_X}\s+sl\s+\S+\s+/e:false\b|\bdel\b{_A}\.evtx\b"),
    "firewall_change": (
        rf"\bnetsh{_X}{_A}\b(?:advfirewall|firewall)\b{_A}\b(?:set|add|delete)\b|\bnetsh{_X}{_A}\bportproxy\b"
        rf"|Set-NetFirewall(?:Profile|Rule)|New-NetFirewallRule|Disable-NetFirewall|Remove-NetFirewallRule"),
    "user_creation": (
        rf"\bnet1?{_X}\s+user\b{_A}\s/add\b|\bnet1?{_X}\s+localgroup\b{_A}\s/add\b|New-LocalUser|Add-LocalGroupMember"
        rf"|New-ADUser|Add-ADGroupMember"),
    "archive_exfil": (
        rf"Compress-Archive|\b7za?{_X}\s+a\b|\brar{_X}\s+a\b|\bwinrar{_X}{_A}\sa\s|\bmakecab{_X}\b"
        rf"|\btar{_X}\s+-?[a-z]*c[a-z]*f|ZipFile\]::CreateFromDirectory|\bftp{_X}\s+-s:"
        rf"|\bcurl{_X}{_A}(?:\s-T\s|--upload-file|\s-F\s|--data-binary|\s-d\s+@)|Invoke-(?:WebRequest|RestMethod){_A}-InFile"
        rf"|\.Upload(?:File|Data|String)(?:Async|TaskAsync)?\b|\brclone{_X}\b|\bmegacmd\b|transfer\.sh|pastebin\.com"),
    # ---- additional tags
    "invoke_expression": r"Invoke-Expression|\biex\b|\.InvokeScript\(|\[ScriptBlock\]::Create\b",
    "reflective_load": (
        r"\[(?:System\.)?Reflection\.Assembly\]::Load(?:File|From)?\b|Assembly\]::Load\(|\bVirtualAlloc(?:Ex)?\b"
        r"|\bCreateRemoteThread\b|\bWriteProcessMemory\b|Marshal\]::Copy|GetDelegateForFunctionPointer|\bDllImport\b"),
    "registry_modify": (
        rf"\breg{_X}\s+(?:add|delete|import|copy|restore|load)\b|New-ItemProperty|Set-ItemProperty|Remove-ItemProperty"
        rf"|\bRegWrite\b|\.Set(?:String|DWORD|QWORD|Binary|ExpandedString|MultiString)Value\b"),
    "uac_bypass": (
        rf"\b(?:fodhelper|computerdefaults|sdclt|slui|wsreset){_X}\b|\\ms-settings\\shell\\open\\command"
        rf"|\\mscfile\\shell\\open\\command|\\exefile\\shell\\open\\command|DelegateExecute|\bcmstp{_X}{_A}/au\b"),
    "process_kill": rf"\btaskkill{_X}{_A}(?:/im|/pid)\b|Stop-Process\b|\btskill{_X}\b",
    "hide_artifacts": rf"\battrib{_X}{_A}\+[hs]\b|\.Attributes\s*=.*Hidden|FileAttributes\]::Hidden",
    "delay": (
        rf"Start-Sleep|\btimeout{_X}\s+/t\b|\bping{_X}\s+(?:-n|/n)\s+\d+\s+(?:127\.0\.0\.1|localhost)"
        rf"|\bchoice{_X}{_A}/t\b|WScript\.Sleep"),
    "self_delete": (
        r"\bdel\b[^\n]*%~?(?:f)?0\b|Remove-Item[^\n]*\$(?:MyInvocation|PSCommandPath)"
        r"|\bping[^\n]*&\s*del\b|DeleteFile\(\s*WScript\.ScriptFullName"),
    "obfuscated": (
        r"(?:\[char\]\s*0?x?[0-9a-f]+\s*[+,]\s*){4,}|-bxor\b|%[A-Za-z0-9_]+:~-?\d+(?:,-?\d+)?%|(?:\^[A-Za-z]){4,}"
        r"|(?:`[A-Za-z]){4,}|\$\{[^}]{1,40}\}\s*=|-join\s*\(?\s*\[char"),
}

TAGS: dict[str, re.Pattern] = {name: re.compile(rx, re.IGNORECASE) for name, rx in _TAG_PATTERNS.items()}

#: canonical names of interpreters / LOLBins recognised as the "interpreter" of a command
INTERPRETERS: tuple[str, ...] = (
    "cmd.exe", "powershell.exe", "powershell_ise.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
    "rundll32.exe", "regsvr32.exe", "wmic.exe", "certutil.exe", "bitsadmin.exe", "schtasks.exe", "reg.exe",
    "net.exe", "net1.exe", "sc.exe", "msiexec.exe", "msbuild.exe", "installutil.exe", "regasm.exe", "regsvcs.exe",
    "cmstp.exe", "forfiles.exe", "vssadmin.exe", "wbadmin.exe", "bcdedit.exe", "netsh.exe", "wevtutil.exe",
    "taskkill.exe", "attrib.exe", "icacls.exe", "curl.exe", "bash.exe", "wsl.exe", "hh.exe", "odbcconf.exe",
    "python.exe", "pythonw.exe", "java.exe", "javaw.exe", "node.exe", "explorer.exe", "conhost.exe",
)
_INTERP_SET = set(INTERPRETERS)
_FIRST_TOKEN = re.compile(r'^\s*(?:"([^"]+)"|(\S+))')


def _exe_name(value: str) -> str:
    name = (value or "").strip().strip('"').replace("/", "\\").rsplit("\\", 1)[-1].lower()
    return name


def detect_interpreter(image: str, command_line: str = "") -> str:
    """Canonical interpreter name (``powershell.exe``, ``cmd.exe`` ...) or the image's file name."""
    candidates = []
    if image:
        candidates.append(_exe_name(image))
    m = _FIRST_TOKEN.match(command_line or "")
    if m:
        candidates.append(_exe_name(m.group(1) or m.group(2)))
    for name in candidates:
        if not name:
            continue
        if name in _INTERP_SET:
            return name
        if name + ".exe" in _INTERP_SET:
            return name + ".exe"
    return next((c for c in candidates if c), "")


def tag_text(text: str, kind: str = "") -> list[str]:
    """Tags (dictionary order) whose pattern matches ``text``."""
    tags: list[str] = []
    if text:
        sample = text[:200_000]
        for name, rx in TAGS.items():
            try:
                if rx.search(sample):
                    tags.append(name)
            except re.error:  # pragma: no cover - patterns are static
                continue
    if kind == "powershell_decoded" and "encoded" not in tags:
        tags.insert(0, "encoded")
    return tags
