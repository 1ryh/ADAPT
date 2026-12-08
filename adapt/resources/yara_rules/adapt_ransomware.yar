/*
    ADAPT starter rule pack - ransomware traits.
*/

rule ADAPT_Ransom_Note_Phrases
{
    meta:
        author = "ADAPT"
        description = "Typical ransom-note wording (files encrypted, pay in bitcoin, decryption key / tool, Tor browser, do not rename files, ...)"
        severity = 7
        mitre = "T1486"
        category = "ransomware"
    strings:
        $s1 = "your files have been encrypted" nocase ascii wide
        $s2 = "all your files are encrypted" nocase ascii wide
        $s3 = "your files are encrypted" nocase ascii wide
        $s4 = "decrypt your files" nocase ascii wide
        $s5 = "pay the ransom" nocase ascii wide
        $s6 = "do not try to decrypt" nocase ascii wide
        $s7 = "recover your files" nocase ascii wide
        $s8 = "restore your files" nocase ascii wide
        $s9 = "your network has been" nocase ascii wide
        $s10 = "files have been locked" nocase ascii wide
        $w1 = "decryption key" nocase ascii wide
        $w2 = "bitcoin" nocase ascii wide
        $w3 = "tor browser" nocase ascii wide
        $w4 = ".onion" nocase ascii wide
        $w5 = "private key" nocase ascii wide
        $w6 = "decryptor" nocase ascii wide
        $w7 = "do not rename" nocase ascii wide
        $w8 = "decryption tool" nocase ascii wide
        $w9 = "monero" nocase ascii wide
        $w10 = "unique id" nocase ascii wide
    condition:
        filesize < 20MB and any of ($s*) and 4 of them
}

rule ADAPT_Ransom_Recovery_Inhibition
{
    meta:
        author = "ADAPT"
        description = "Several commands that delete shadow copies / backups or disable Windows recovery (vssadmin, wmic shadowcopy, wbadmin, bcdedit)"
        severity = 8
        mitre = "T1490"
        category = "ransomware"
    strings:
        $v1 = /vssadmin(\.exe)?["']?\s+delete\s+shadows/ nocase ascii wide
        $v2 = /shadowcopy\s+delete/ nocase ascii wide
        $v3 = /recoveryenabled\s+["']?(no|off)\b/ nocase ascii wide
        $v4 = /wbadmin(\.exe)?["']?\s+delete\s+(catalog|systemstatebackup|backup)/ nocase ascii wide
        $v5 = /bootstatuspolicy\s+["']?ignoreallfailures/ nocase ascii wide
        $v6 = /Win32_Shadow[Cc]opy[^\n]{0,80}\.Delete\s*\(/ nocase ascii wide
    condition:
        filesize < 50MB and 2 of them
}
