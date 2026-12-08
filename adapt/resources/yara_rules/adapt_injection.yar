/*
    ADAPT starter rule pack - process injection, reflective loading, shellcode.

    Import-based rules skip binaries that export the APIs themselves (kernel32,
    kernelbase, ntdll, ...). The string rule only fires when the API names are
    present but NOT imported (dynamic resolution) or in non-PE data.
*/

import "pe"

rule ADAPT_Injection_Remote_Thread_Imports
{
    meta:
        author = "ADAPT"
        description = "Imports the classic remote process injection API set (VirtualAllocEx + WriteProcessMemory + CreateRemoteThread / NtCreateThreadEx / QueueUserAPC)"
        severity = 5
        mitre = "T1055,T1055.001"
        category = "injection"
    condition:
        uint16(0) == 0x5A4D and
        not pe.exports("WriteProcessMemory") and not pe.exports("NtWriteVirtualMemory") and
        (pe.imports("kernel32.dll", "VirtualAllocEx") or pe.imports("kernel32.dll", "VirtualAllocExNuma")) and
        pe.imports("kernel32.dll", "WriteProcessMemory") and
        (pe.imports("kernel32.dll", "CreateRemoteThread") or pe.imports("kernel32.dll", "CreateRemoteThreadEx") or
         pe.imports("ntdll.dll", "NtCreateThreadEx") or pe.imports("ntdll.dll", "RtlCreateUserThread") or
         pe.imports("kernel32.dll", "QueueUserAPC") or pe.imports("ntdll.dll", "NtQueueApcThread"))
}

rule ADAPT_Injection_Process_Hollowing_Imports
{
    meta:
        author = "ADAPT"
        description = "Imports the process hollowing API set (NtUnmapViewOfSection + WriteProcessMemory + SetThreadContext + ResumeThread)"
        severity = 7
        mitre = "T1055.012"
        category = "injection"
    condition:
        uint16(0) == 0x5A4D and
        not pe.exports("NtUnmapViewOfSection") and not pe.exports("SetThreadContext") and
        (pe.imports("ntdll.dll", "NtUnmapViewOfSection") or pe.imports("ntdll.dll", "ZwUnmapViewOfSection")) and
        (pe.imports("kernel32.dll", "WriteProcessMemory") or pe.imports("ntdll.dll", "NtWriteVirtualMemory")) and
        (pe.imports("kernel32.dll", "SetThreadContext") or pe.imports("kernel32.dll", "Wow64SetThreadContext") or
         pe.imports("ntdll.dll", "NtSetContextThread")) and
        (pe.imports("kernel32.dll", "ResumeThread") or pe.imports("ntdll.dll", "NtResumeThread"))
}

rule ADAPT_Injection_Dynamic_API_Strings
{
    meta:
        author = "ADAPT"
        description = "Process injection / hollowing API names present as strings in an executable that does not import them (resolved at run time with GetProcAddress), or embedded in non-PE data"
        severity = 6
        mitre = "T1055,T1106"
        category = "injection"
    strings:
        $w1 = "WriteProcessMemory" ascii wide
        $w2 = "NtWriteVirtualMemory" ascii wide
        $a1 = "VirtualAllocEx" ascii wide
        $a2 = "CreateRemoteThread" ascii wide
        $a3 = "NtUnmapViewOfSection" ascii wide
        $a4 = "ZwUnmapViewOfSection" ascii wide
        $a5 = "SetThreadContext" ascii wide
        $a6 = "QueueUserAPC" ascii wide
        $a7 = "NtCreateThreadEx" ascii wide
        $a8 = "RtlCreateUserThread" ascii wide
        $a9 = "NtMapViewOfSection" ascii wide
        $g1 = "GetProcAddress" ascii wide
        $g2 = "LdrGetProcedureAddress" ascii wide
    condition:
        filesize < 50MB and any of ($w*) and
        (
            (uint16(0) == 0x5A4D and not pe.is_dll() and
             not pe.exports("WriteProcessMemory") and not pe.exports("NtWriteVirtualMemory") and
             not pe.imports(/.*/, /^(WriteProcessMemory|NtWriteVirtualMemory|ZwWriteVirtualMemory)$/) and
             3 of ($a*) and any of ($g*))
            or
            (uint16(0) != 0x5A4D and 2 of ($a*))
        )
}

rule ADAPT_Reflective_Loader
{
    meta:
        author = "ADAPT"
        description = "Reflective DLL loading: ReflectiveLoader export or export name string (Metasploit / Cobalt Strike style payload DLLs)"
        severity = 8
        mitre = "T1620,T1055.001"
        category = "injection"
    strings:
        $s1 = /Reflective[L]oader/ ascii wide
    condition:
        (uint16(0) == 0x5A4D and pe.exports(/Reflective[L]oader/)) or $s1
}

rule ADAPT_Shellcode_ROR13_API_Hashes
{
    meta:
        author = "ADAPT"
        description = "Shellcode resolving APIs by ROR13 hash (block_api style: pushed LoadLibraryA, GetProcAddress, VirtualAlloc, WinExec, connect, ... hashes)"
        severity = 8
        mitre = "T1055,T1106"
        category = "shellcode"
    strings:
        $h1 = { ( 68 | 41 BA ) 4C 77 26 07 }
        $h2 = { ( 68 | 41 BA ) 49 F7 02 78 }
        $h3 = { ( 68 | 41 BA ) 58 A4 53 E5 }
        $h4 = { ( 68 | 41 BA ) 29 80 6B 00 }
        $h5 = { ( 68 | 41 BA ) F0 B5 A2 56 }
        $h6 = { ( 68 | 41 BA ) 3A 56 79 A7 }
        $h7 = { ( 68 | 41 BA ) 31 8B 6F 87 }
        $h8 = { ( 68 | 41 BA ) 99 A5 74 61 }
        $h9 = { ( 68 | 41 BA ) 79 CC 3F 86 }
        $h10 = { ( 68 | 41 BA ) 08 87 1D 60 }
    condition:
        filesize < 50MB and 3 of them
}
