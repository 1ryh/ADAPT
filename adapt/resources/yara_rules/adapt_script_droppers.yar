/*
    ADAPT starter rule pack - script droppers and living-off-the-land downloads.

    All rules are limited to non-PE files (scripts, HTA, documents, LNK targets
    written as text, ...).
*/

rule ADAPT_Script_HTTP_Download_And_Execute
{
    meta:
        author = "ADAPT"
        description = "Script downloads a file over HTTP (XMLHTTP / WinHttp), writes it with ADODB.Stream and runs it"
        severity = 7
        mitre = "T1105,T1059.005,T1059.007"
        category = "dropper"
    strings:
        $h1 = "XMLHTTP" nocase ascii wide
        $h2 = "WinHttpRequest" nocase ascii wide
        $st = "ADODB.Stream" nocase ascii wide
        $sv = "SaveToFile" nocase ascii wide
        $r1 = /\.Run[\s(]/ nocase ascii wide
        $r2 = "ShellExecute" nocase ascii wide
        $r3 = "Win32_Process" nocase ascii wide
        $r4 = /\.Exec\s*\(/ nocase ascii wide
    condition:
        uint16(0) != 0x5A4D and filesize < 20MB and any of ($h*) and $st and $sv and any of ($r*)
}

rule ADAPT_LOLBin_Download_Commands
{
    meta:
        author = "ADAPT"
        description = "Living-off-the-land download or proxy execution command line (certutil -urlcache, bitsadmin /transfer, mshta http/vbscript, regsvr32 /i:http scrobj, rundll32 javascript:, msiexec http)"
        severity = 7
        mitre = "T1105,T1218"
        category = "dropper"
    strings:
        $c1 = /certutil(\.exe)?["']?\s[^\n]{0,60}-urlcache[^\n]{0,100}https?:\/\// nocase ascii wide
        $b1 = /bitsadmin(\.exe)?["']?\s[^\n]{0,60}\/transfer[^\n]{0,120}https?:\/\// nocase ascii wide
        $m1 = /mshta(\.exe)?["']?\s+["']?(https?:\/\/|vbscript:|javascript:)/ nocase ascii wide
        $r1 = /regsvr32(\.exe)?["']?\s[^\n]{0,60}\/i:\s*["']?https?:\/\/[^\n]{0,200}scrobj/ nocase ascii wide
        $r2 = /rundll32(\.exe)?["']?\s[^\n]{0,20}javascript:/ nocase ascii wide
        $r3 = /msiexec(\.exe)?["']?\s[^\n]{0,30}\/(i|q|package)[^\n]{0,30}https?:\/\// nocase ascii wide
    condition:
        uint16(0) != 0x5A4D and filesize < 20MB and any of them
}

rule ADAPT_Batch_Caret_Obfuscation
{
    meta:
        author = "ADAPT"
        description = "Heavily caret-obfuscated batch / command line (p^o^w^e^r^s^h^e^l^l style)"
        severity = 5
        mitre = "T1027,T1059.003"
        category = "script"
    strings:
        $c = /[a-zA-Z]\^[a-zA-Z]\^[a-zA-Z]\^[a-zA-Z]\^[a-zA-Z]/ ascii wide
    condition:
        uint16(0) != 0x5A4D and filesize < 20MB and #c >= 2
}

rule ADAPT_JS_Eval_CharCode_Obfuscation
{
    meta:
        author = "ADAPT"
        description = "JavaScript that builds code from long String.fromCharCode() number lists and evaluates it (eval, Function, setTimeout, document.write)"
        severity = 6
        mitre = "T1027,T1059.007"
        category = "script"
    strings:
        $f = /fromCharCode\s*\(\s*([0-9]{1,5}\s*[,+\-*]\s*){20,}/ nocase ascii wide
        $e1 = /\beval\s*\(/ nocase ascii wide
        $e2 = /new\s+Function\s*\(/ nocase ascii wide
        $e3 = /set(Timeout|Interval)\s*\(\s*[a-zA-Z_$]/ nocase ascii wide
        $e4 = "document.write" nocase ascii wide
    condition:
        uint16(0) != 0x5A4D and filesize < 20MB and $f and any of ($e*)
}

rule ADAPT_VBS_Chr_Concatenation
{
    meta:
        author = "ADAPT"
        description = "VBScript / VBA building strings from long Chr() / ChrW() concatenation chains"
        severity = 5
        mitre = "T1027,T1059.005"
        category = "script"
    strings:
        $c = /(Chr[WB]?\s*\(\s*[0-9&Hh+\-*\/ ]{1,20}\)\s*&\s*){15,}/ nocase ascii wide
    condition:
        uint16(0) != 0x5A4D and filesize < 20MB and $c
}

rule ADAPT_HTA_Script_Execution
{
    meta:
        author = "ADAPT"
        description = "HTML application (HTA) whose script runs programs (WScript.Shell, Shell.Application, PowerShell, ActiveXObject)"
        severity = 6
        mitre = "T1218.005"
        category = "script"
    strings:
        $hta = /<hta:application/ nocase ascii wide
        $s1 = "WScript.Shell" nocase ascii wide
        $s2 = "Shell.Application" nocase ascii wide
        $s3 = "powershell" nocase ascii wide
        $s4 = /\.(Run|Exec|ShellExecute)\s*[( "]/ nocase ascii wide
        $s5 = "ActiveXObject" nocase ascii wide
    condition:
        uint16(0) != 0x5A4D and filesize < 20MB and $hta and 2 of ($s*)
}
