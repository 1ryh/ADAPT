/*
    ADAPT starter rule pack - credential theft.

    Tool-specific strings are written as regular expressions with character
    classes so that this rule file does not itself look like tool output.
*/

rule ADAPT_Credential_Dumping_Tool_Strings
{
    meta:
        author = "ADAPT"
        description = "Strings of Mimikatz-like credential dumping tools (sekurlsa / lsadump / kerberos / dpapi modules, logon passwords)"
        severity = 9
        mitre = "T1003.001,T1003"
        category = "credential_access"
    strings:
        $m1 = /sekurls[a]::/ nocase ascii wide
        $m2 = /lsadum[p]::/ nocase ascii wide
        $m3 = /kerbero[s]::(ptt|list|golden|purge|tgt)/ nocase ascii wide
        $m4 = /privileg[e]::debug/ nocase ascii wide
        $m5 = /mimi[k]atz/ nocase ascii wide
        $m6 = /gentilkiw[i]/ nocase ascii wide
        $m7 = /logonpasswor[d]s/ nocase ascii wide
        $m8 = /dpap[i]::(masterkey|cred|chrome|vault)/ nocase ascii wide
        $m9 = /toke[n]::elevate/ nocase ascii wide
    condition:
        filesize < 50MB and 2 of them
}

rule ADAPT_Credential_LSASS_Dump
{
    meta:
        author = "ADAPT"
        description = "LSASS memory dumping (comsvcs.dll MiniDump or procdump -ma lsass command lines; MiniDumpWriteDump + lsass + SeDebugPrivilege in scripts)"
        severity = 8
        mitre = "T1003.001"
        category = "credential_access"
    strings:
        $l = "lsass" nocase ascii wide
        $d1 = "MiniDumpWriteDump" ascii wide
        $d2 = "SeDebugPrivilege" ascii wide
        $c1 = /comsvcs(\.dll)?["']?\s*,\s*#?(MiniDump|24)\s+[^\n\x00]{1,80}\bfull\b/ nocase ascii wide
        $p1 = /procdump(64)?(\.exe)?["']?\s[^\n]{0,40}-ma\s[^\n]{0,20}lsass/ nocase ascii wide
    condition:
        filesize < 50MB and
        ((uint16(0) != 0x5A4D and $l and $d1 and $d2) or ($c1 and $l) or $p1)
}

rule ADAPT_Credential_Browser_Stealer
{
    meta:
        author = "ADAPT"
        description = "Accesses the credential / cookie stores of several browsers and decrypts them with DPAPI (typical infostealer behaviour)"
        severity = 7
        mitre = "T1555.003,T1539"
        category = "credential_access"
    strings:
        $b1 = "\\Google\\Chrome\\User Data" nocase ascii wide
        $b2 = "\\Mozilla\\Firefox\\Profiles" nocase ascii wide
        $b3 = "\\Microsoft\\Edge\\User Data" nocase ascii wide
        $b4 = "\\BraveSoftware\\Brave-Browser" nocase ascii wide
        $b5 = "\\Opera Software\\Opera Stable" nocase ascii wide
        $b6 = "\\Yandex\\YandexBrowser" nocase ascii wide
        $f1 = "Login Data" ascii wide
        $f2 = "logins.json" ascii wide
        $f3 = "key4.db" ascii wide
        $f4 = "encrypted_key" ascii wide
        $f5 = "Local State" ascii wide
        $f6 = "Cookies" ascii wide
        $k1 = "CryptUnprotectData" ascii wide
        $k2 = "BCryptDecrypt" ascii wide
        $q1 = /SELECT\s+(action_url|origin_url)\s*,\s*username_value\s*,\s*password_value/ nocase ascii wide
    condition:
        filesize < 50MB and ($q1 or (3 of ($b*) and 2 of ($f*) and any of ($k*)))
}

rule ADAPT_Credential_Registry_Hive_Dump
{
    meta:
        author = "ADAPT"
        description = "Saves the SAM / SYSTEM / SECURITY registry hives or copies NTDS.dit for offline credential extraction"
        severity = 8
        mitre = "T1003.002,T1003.003"
        category = "credential_access"
    strings:
        $r1 = /reg(\.exe)?["']?\s+save\s+["']?hklm\\sam\b/ nocase ascii wide
        $r2 = /reg(\.exe)?["']?\s+save\s+["']?hklm\\system\b/ nocase ascii wide
        $r3 = /reg(\.exe)?["']?\s+save\s+["']?hklm\\security\b/ nocase ascii wide
        $n1 = /ntdsutil(\.exe)?["']?\s[^\n]{0,60}\bifm\b[^\n]{0,60}create\s+full/ nocase ascii wide
        $n2 = /copy[^\n]{0,120}\\ntds\\ntds\.dit/ nocase ascii wide
    condition:
        filesize < 50MB and (($r1 and ($r2 or $r3)) or $n1 or $n2)
}
