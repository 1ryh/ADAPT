/*
    ADAPT starter rule pack - Office / VBA macros.

    Matches plain-text VBA (exported modules, OLE streams with readable source
    fragments, MHT/XML documents). Macros inside OOXML containers (.docm/.xlsm)
    are deflate-compressed and are handled by the document analysis plugins.
*/

rule ADAPT_Office_Macro_AutoExec_Shell
{
    meta:
        author = "ADAPT"
        description = "VBA macro with an auto-execute entry point (AutoOpen, Document_Open, Workbook_Open, ...) that launches programs or creates scriptable COM objects"
        severity = 6
        mitre = "T1204.002,T1059.005"
        category = "macro"
    strings:
        $vba1 = "Attribute VB_" nocase ascii wide
        $vba2 = "_VBA_PROJECT" ascii wide
        $vba3 = "ThisDocument" ascii wide
        $vba4 = "ThisWorkbook" ascii wide
        $auto1 = "AutoOpen" nocase ascii wide
        $auto2 = "Auto_Open" nocase ascii wide
        $auto3 = "Document_Open" nocase ascii wide
        $auto4 = "Workbook_Open" nocase ascii wide
        $auto5 = "AutoExec" nocase ascii wide
        $auto6 = "AutoClose" nocase ascii wide
        $auto7 = "Auto_Close" nocase ascii wide
        $auto8 = "Document_Close" nocase ascii wide
        $auto9 = "Workbook_Activate" nocase ascii wide
        $exec1 = "WScript.Shell" nocase ascii wide
        $exec2 = /\bShell\s*\(/ nocase ascii wide
        $exec3 = "Shell.Application" nocase ascii wide
        $exec4 = "CreateObject" nocase ascii wide
        $exec5 = "Win32_Process" nocase ascii wide
        $exec6 = "ShellExecute" nocase ascii wide
        $exec7 = "powershell" nocase ascii wide
        $exec8 = "CallByName" nocase ascii wide
        $exec9 = "MacScript" nocase ascii wide
    condition:
        uint16(0) != 0x5A4D and filesize < 50MB and any of ($vba*) and any of ($auto*) and 2 of ($exec*)
}

rule ADAPT_Office_Macro_Downloader
{
    meta:
        author = "ADAPT"
        description = "VBA macro that downloads files (URLDownloadToFile declaration, or XMLHTTP / WinHttp request saved with ADODB.Stream)"
        severity = 7
        mitre = "T1105,T1059.005"
        category = "macro"
    strings:
        $vba1 = "Attribute VB_" nocase ascii wide
        $vba2 = "_VBA_PROJECT" ascii wide
        $vba3 = /Declare\s+(PtrSafe\s+)?Function\s+URLDownloadToFile/ nocase ascii wide
        $d1 = "URLDownloadToFile" nocase ascii wide
        $d2 = "MSXML2.XMLHTTP" nocase ascii wide
        $d3 = "Microsoft.XMLHTTP" nocase ascii wide
        $d4 = "WinHttp.WinHttpRequest" nocase ascii wide
        $d5 = "MSXML2.ServerXMLHTTP" nocase ascii wide
        $s1 = "ADODB.Stream" nocase ascii wide
        $s2 = "SaveToFile" nocase ascii wide
        $s3 = "responseBody" nocase ascii wide
    condition:
        uint16(0) != 0x5A4D and filesize < 50MB and
        (
            $vba3 or
            (any of ($vba1, $vba2) and ($d1 or (any of ($d2, $d3, $d4, $d5) and 2 of ($s*))))
        )
}
