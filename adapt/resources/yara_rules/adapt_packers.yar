/*
    ADAPT starter rule pack - packers and protectors.

    The bundled rules are heuristics meant to raise analyst attention; they are
    not verdicts. Add your own rules to "yara_rules" next to adapt.exe or to
    %APPDATA%\ADAPT\yara_rules (one broken file never disables the others).
*/

import "pe"
import "math"

rule ADAPT_Packer_UPX
{
    meta:
        author = "ADAPT"
        description = "UPX packed executable (UPX0/UPX1 section names or the UPX! stub marker in the headers)"
        severity = 4
        mitre = "T1027.002"
        category = "packer"
    strings:
        $magic = "UPX!" ascii
    condition:
        uint16(0) == 0x5A4D and
        (
            for any s in pe.sections : (s.name == "UPX0" or s.name == "UPX1" or s.name == "UPX2") or
            $magic in (0 .. 0x1000)
        )
}

rule ADAPT_Packer_Section_Names
{
    meta:
        author = "ADAPT"
        description = "Section names of well-known packers / protectors (ASPack, Themida/WinLicense, VMProtect, MPRESS, PECompact, Petite, NsPack, Enigma, kkrunchy, RLPack, Upack, MEW, ...)"
        severity = 5
        mitre = "T1027.002"
        category = "packer"
    condition:
        uint16(0) == 0x5A4D and
        for any s in pe.sections : (
            s.name == ".aspack" or s.name == ".adata" or s.name == ".ASPack" or
            s.name == ".themida" or s.name == "Themida" or s.name == ".winlice" or
            s.name == ".vmp0" or s.name == ".vmp1" or s.name == ".vmp2" or
            s.name == ".MPRESS1" or s.name == ".MPRESS2" or
            s.name == "pec1" or s.name == "pec2" or s.name == "PEC2" or s.name == "PEC2TO" or s.name == "PECompact2" or
            s.name == ".petite" or s.name == ".nsp0" or s.name == ".nsp1" or s.name == ".nsp2" or
            s.name == ".enigma1" or s.name == ".enigma2" or s.name == "kkrunchy" or
            s.name == ".RLPack" or s.name == ".Upack" or s.name == ".ByDwing" or s.name == "MEW" or
            s.name == ".yP" or s.name == ".y0da" or s.name == ".MaskPE" or s.name == ".perplex" or
            s.name == ".spack" or s.name == ".svkp" or s.name == ".WWPACK" or s.name == ".WWP32" or
            s.name == ".neolite" or s.name == ".neolit" or s.name == ".taz" or s.name == ".sforce3" or
            s.name == ".ccg" or s.name == "BitArts" or s.name == ".tsuarch" or s.name == ".tsustub" or
            s.name == ".charmve" or s.name == ".pelock" or s.name == "PELOCKnt" or s.name == ".shrink1" or
            s.name == ".shrink2" or s.name == ".shrink3"
        )
}

rule ADAPT_Packer_High_Entropy_Entry_Section
{
    meta:
        author = "ADAPT"
        description = "Native executable whose entry point lies in a high-entropy (> 7.2) section while the import table is tiny (<= 3 DLLs, <= 20 functions) - typical for packed or encrypted executables"
        severity = 5
        mitre = "T1027.002"
        category = "packer"
    condition:
        uint16(0) == 0x5A4D and
        pe.number_of_imports <= 3 and
        pe.number_of_imported_functions <= 20 and
        pe.data_directories[14].virtual_address == 0 and
        for any s in pe.sections : (
            s.raw_data_size > 0x400 and
            pe.entry_point >= s.raw_data_offset and
            pe.entry_point < s.raw_data_offset + s.raw_data_size and
            math.entropy(s.raw_data_offset, s.raw_data_size) > 7.2
        )
}
