/*
    ADAPT starter rule pack - PowerShell abuse.

    Script rules only fire on non-PE files (uint16(0) != 0x5A4D) to keep false
    positives on legitimate binaries (PowerShell itself, .NET framework) low.
    Some indicator strings are written as regular expressions with character
    classes so that this rule file itself is not mistaken for a script.
*/

rule ADAPT_PowerShell_Download_Cradle
{
    meta:
        author = "ADAPT"
        description = "PowerShell download cradle: a web download (DownloadString, Invoke-WebRequest, ...) executed in memory with IEX / Invoke-Expression, or a Net.WebClient download"
        severity = 7
        mitre = "T1059.001,T1105"
        category = "script"
    strings:
        $c1 = /(\bIEX\b|Invoke-Expression)[^\n]{0,200}(DownloadString|DownloadData|Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b|Net\.WebClient)/ nocase ascii wide
        $c2 = /(DownloadString|DownloadData|Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b)[^\n]{0,200}\|\s*(\bIEX\b|Invoke-Expression)/ nocase ascii wide
        $c3 = /New-Object\s+(System\.)?Net\.WebClient\)?[^\n]{0,100}\.Download(String|File|Data)(Async)?\s*\(/ nocase ascii wide
        $c4 = /Start-BitsTransfer[^\n]{0,120}https?:\/\// nocase ascii wide
    condition:
        uint16(0) != 0x5A4D and filesize < 20MB and any of them
}

rule ADAPT_PowerShell_Encoded_Command
{
    meta:
        author = "ADAPT"
        description = "PowerShell started with an encoded command (-e / -enc / -EncodedCommand followed by a long Base64 string)"
        severity = 6
        mitre = "T1059.001,T1027"
        category = "script"
    strings:
        $ps1 = "powershell" nocase ascii wide
        $ps2 = "pwsh" nocase ascii wide
        $enc = /\s[\-\/]e(c|n|nc|nco|ncod|ncode|ncoded|ncodedc|ncodedco|ncodedcom|ncodedcomm|ncodedcomma|ncodedcomman|ncodedcommand)?\s+['"]?[A-Za-z0-9+\/]{40,}/ nocase ascii wide
    condition:
        uint16(0) != 0x5A4D and filesize < 20MB and any of ($ps*) and $enc
}

rule ADAPT_PowerShell_Compressed_Base64_Payload
{
    meta:
        author = "ADAPT"
        description = "PowerShell that decompresses a Base64 payload in memory (FromBase64String + GzipStream / DeflateStream) and executes or reads it"
        severity = 6
        mitre = "T1027,T1140,T1059.001"
        category = "script"
    strings:
        $b64 = "FromBase64String" nocase ascii wide
        $gz1 = "GzipStream" nocase ascii wide
        $gz2 = "DeflateStream" nocase ascii wide
        $gz3 = "IO.Compression" nocase ascii wide
        $mem = "MemoryStream" nocase ascii wide
        $ex1 = /\bIEX\b/ nocase ascii wide
        $ex2 = "Invoke-Expression" nocase ascii wide
        $ex3 = "ReadToEnd" nocase ascii wide
    condition:
        uint16(0) != 0x5A4D and filesize < 20MB and $b64 and any of ($gz*) and $mem and any of ($ex*)
}

rule ADAPT_PowerShell_AMSI_Bypass
{
    meta:
        author = "ADAPT"
        description = "AMSI tampering from a script: AMSI internals (amsiInitFailed, AmsiScanBuffer, AmsiUtils) combined with reflection or memory patching"
        severity = 8
        mitre = "T1562.001"
        category = "evasion"
    strings:
        $a1 = /[Aa]msi[Ii]nit[Ff]ailed/ ascii wide
        $a2 = /[Aa]msi[Ss]can[Bb]uffer/ ascii wide
        $a3 = /Management\.Automation\.[Aa]msi[Uu]tils/ ascii wide
        $a4 = /[Aa]msi[Cc]ontext/ ascii wide
        $r1 = "GetField" nocase ascii wide
        $r2 = "NonPublic" nocase ascii wide
        $r3 = "VirtualProtect" nocase ascii wide
        $r4 = "SetValue" nocase ascii wide
        $r5 = "GetProcAddress" nocase ascii wide
    condition:
        uint16(0) != 0x5A4D and filesize < 20MB and any of ($a*) and 2 of ($r*)
}

rule ADAPT_PowerShell_Defender_Tampering
{
    meta:
        author = "ADAPT"
        description = "Disables Microsoft Defender features or adds Defender exclusions (Set-MpPreference -Disable*, Add-MpPreference -Exclusion*, DisableAntiSpyware)"
        severity = 8
        mitre = "T1562.001"
        category = "evasion"
    strings:
        $p1 = /Set-MpPreference[^\n]{0,200}-Disable(RealtimeMonitoring|BehaviorMonitoring|IOAVProtection|ScriptScanning|IntrusionPreventionSystem|BlockAtFirstSeen|ArchiveScanning|PrivacyMode)\s+(\$true|1)/ nocase ascii wide
        $p2 = /Add-MpPreference[^\n]{0,100}-Exclusion(Path|Process|Extension|IpAddress)/ nocase ascii wide
        $p3 = /DisableAntiSpyware[^\n]{0,60}(\/d\s+1|-Value\s+1|dword:00000001)/ nocase ascii wide
    condition:
        uint16(0) != 0x5A4D and filesize < 20MB and any of them
}

rule ADAPT_PowerShell_Stealth_Flags
{
    meta:
        author = "ADAPT"
        description = "PowerShell launched with a hidden window together with execution-policy bypass or no-profile flags"
        severity = 5
        mitre = "T1059.001,T1564.003"
        category = "script"
    strings:
        $ps = "powershell" nocase ascii wide
        $h = /\s[\-\/]w(i|in|ind|indo|indow|indows|indowst|indowsty|indowstyl|indowstyle)?\s+['"]?(hidden|1)\b/ nocase ascii wide
        $b = /\s[\-\/](ep|ex|exec|executionpolicy)\s+['"]?(bypass|unrestricted)\b/ nocase ascii wide
        $n = /\s[\-\/](nop|nopr|nopro|noprofile)\b/ nocase ascii wide
    condition:
        uint16(0) != 0x5A4D and filesize < 20MB and $ps and $h and ($b or $n)
}
