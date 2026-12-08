/*
    ADAPT starter rule pack - miscellaneous traits (persistence from scripts,
    anti-VM checks, encoded executables, exfiltration channels, keyloggers).
*/

rule ADAPT_Script_Persistence
{
    meta:
        author = "ADAPT"
        description = "Script creates autostart persistence (Run / RunOnce key write, scheduled task creation, Startup folder copy, WMI event subscription)"
        severity = 5
        mitre = "T1547.001,T1053.005,T1546.003"
        category = "persistence"
    strings:
        $run = /\\Microsoft\\Windows\\CurrentVersion\\Run(Once)?\b/ nocase ascii wide
        $startup = /\\Start Menu\\Programs\\Startup/ nocase ascii wide
        $task1 = /schtasks(\.exe)?["']?\s+\/create/ nocase ascii wide
        $task2 = /(Register-ScheduledTask|New-ScheduledTaskAction)\s[^\n]{0,200}-(Action|Execute)\b/ nocase ascii wide
        $wmi1 = "CommandLineEventConsumer" nocase ascii wide
        $wmi2 = "ActiveScriptEventConsumer" nocase ascii wide
        $wr1 = "RegWrite" nocase ascii wide
        $wr2 = /\breg(\.exe)?["']?\s+add\b/ nocase ascii wide
        $wr3 = /(Set|New)-ItemProperty/ nocase ascii wide
        $wr4 = /(CopyFile|Copy-Item|\bcopy\s)/ nocase ascii wide
    condition:
        uint16(0) != 0x5A4D and filesize < 20MB and
        (($run and any of ($wr1, $wr2, $wr3)) or ($startup and $wr4) or any of ($task*) or any of ($wmi*))
}

rule ADAPT_AntiVM_Strings
{
    meta:
        author = "ADAPT"
        description = "Many virtual machine / sandbox artefact names (VirtualBox, VMware, QEMU, Xen, Parallels, Sandboxie, Wine, Cuckoo) used for environment checks"
        severity = 5
        mitre = "T1497.001"
        category = "evasion"
    strings:
        $v1 = "VBoxService" nocase ascii wide
        $v2 = "VBoxTray" nocase ascii wide
        $v3 = "VBoxGuest" nocase ascii wide
        $v4 = "VBoxHook" nocase ascii wide
        $v5 = "VBOX__" ascii wide
        $v6 = "vmtoolsd" nocase ascii wide
        $v7 = "VMware Tools" nocase ascii wide
        $v8 = "vmmouse" nocase ascii wide
        $v9 = "VMwareVMware" ascii
        $v10 = "XenVMMXenVMM" ascii
        $v11 = "KVMKVMKVM" ascii
        $v12 = "qemu-ga" nocase ascii wide
        $v13 = "xenservice" nocase ascii wide
        $v14 = "prl_tools" nocase ascii wide
        $v15 = "SbieDll" nocase ascii wide
        $v16 = "wine_get_unix_file_name" ascii
        $v17 = "cuckoomon" nocase ascii wide
        $v18 = "vmsrvc" nocase ascii wide
        $v19 = "vmusrvc" nocase ascii wide
    condition:
        filesize < 50MB and 4 of them
}

rule ADAPT_Embedded_Encoded_PE
{
    meta:
        author = "ADAPT"
        description = "Base64, hex or byte-array encoded Windows executable (MZ header) embedded in a non-PE file"
        severity = 6
        mitre = "T1027,T1027.009"
        category = "dropper"
    strings:
        $b1 = "TVqQAAMAAAAEAAAA" ascii wide
        $b2 = "TVpQAAIAAAAEAA8A" ascii wide
        $b3 = "AAAAEAAAAMAAQqVT" ascii wide
        $h1 = "4D5A90000300000004000000FFFF0000" nocase ascii wide
        $a1 = /0x4d\s*,\s*0x5a\s*,\s*0x90\s*,\s*0x00\s*,\s*0x03\s*,/ nocase ascii wide
        $a2 = /\b77\s*,\s*90\s*,\s*144\s*,\s*0\s*,\s*3\s*,\s*0\s*,/ ascii wide
    condition:
        uint16(0) != 0x5A4D and filesize < 50MB and any of them
}

rule ADAPT_Exfil_Webhook_Channels
{
    meta:
        author = "ADAPT"
        description = "Discord webhook or Telegram bot API endpoints, frequently used for data exfiltration and command and control"
        severity = 6
        mitre = "T1567,T1102"
        category = "exfiltration"
    strings:
        $d1 = /discord(app)?\.com\/api\/webhooks\/[0-9]{5,25}\// nocase ascii wide
        $t1 = /api\.telegram\.org\/bot[0-9]{5,12}:[A-Za-z0-9_\-]{20,}/ ascii wide
        $t2 = /api\.telegram\.org\/bot[^\s"']{0,80}\/(sendMessage|sendDocument|sendPhoto)/ nocase ascii wide
    condition:
        filesize < 50MB and any of them
}

rule ADAPT_Keylogger_Strings
{
    meta:
        author = "ADAPT"
        description = "Keylogger indicators: key-state polling or keyboard hooks combined with key-name markers such as [BACKSPACE], [ENTER], [TAB]"
        severity = 6
        mitre = "T1056.001"
        category = "collection"
    strings:
        $a1 = "GetAsyncKeyState" ascii wide
        $a2 = "SetWindowsHookEx" ascii wide
        $a3 = "GetKeyState" ascii wide
        $k1 = "[BACKSPACE]" nocase ascii wide
        $k2 = "[ENTER]" nocase ascii wide
        $k3 = "[TAB]" nocase ascii wide
        $k4 = "[SHIFT]" nocase ascii wide
        $k5 = "[CAPSLOCK]" nocase ascii wide
        $k6 = "[CTRL]" nocase ascii wide
        $k7 = "[ESC]" nocase ascii wide
        $k8 = "[DEL]" nocase ascii wide
    condition:
        filesize < 50MB and any of ($a*) and 3 of ($k*)
}
