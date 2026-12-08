"""Lookup tables used by the ``pe`` static plugin (suspicious APIs, packer section names...).

Modules whose name starts with ``_`` are skipped by plugin discovery.
"""

from __future__ import annotations

import re

#: category -> API names (without the A/W suffix; ``Zw`` names are matched as ``Nt``)
SUSPICIOUS_APIS: dict[str, frozenset[str]] = {
    "injection": frozenset({
        "VirtualAllocEx", "VirtualAllocExNuma", "VirtualProtectEx", "WriteProcessMemory", "CreateRemoteThread",
        "CreateRemoteThreadEx", "NtCreateThreadEx", "NtCreateThread", "RtlCreateUserThread", "QueueUserAPC",
        "QueueUserAPC2", "NtQueueApcThread", "NtQueueApcThreadEx", "SetThreadContext", "NtSetContextThread",
        "Wow64SetThreadContext", "NtUnmapViewOfSection", "NtMapViewOfSection", "NtCreateSection",
        "NtWriteVirtualMemory", "NtAllocateVirtualMemory", "MapViewOfFile2", "MapViewOfFile3", "MapViewOfFileNuma2",
        "RtlRemoteCall", "NtResumeThread", "CreateProcessInternal", "NtTestAlert",
    }),
    "anti_debug": frozenset({
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "NtSetInformationThread",
        "DebugActiveProcess", "DbgUiRemoteBreakin", "DbgBreakPoint", "BlockInput", "NtYieldExecution",
        "NtQueryObject", "NtSystemDebugControl", "AddVectoredExceptionHandler", "RemoveVectoredExceptionHandler",
    }),
    "keylogging": frozenset({
        "SetWindowsHookEx", "GetAsyncKeyState", "GetKeyboardState", "CallNextHookEx", "GetRawInputData",
        "RegisterRawInputDevices", "AttachThreadInput", "MapVirtualKeyEx", "ToUnicodeEx",
    }),
    "spying": frozenset({
        "GetClipboardData", "GetForegroundWindow", "capCreateCaptureWindow", "capGetDriverDescription",
        "waveInOpen", "waveInStart", "PrintWindow", "GetWindowDC", "BitBlt", "StretchBlt",
    }),
    "network": frozenset({
        "WSAStartup", "socket", "connect", "send", "recv", "sendto", "recvfrom", "bind", "listen", "accept",
        "gethostbyname", "getaddrinfo", "GetAddrInfo", "GetAddrInfoEx", "inet_addr", "inet_pton", "WSASocket",
        "WSAConnect", "WSASend", "WSARecv", "InternetOpen", "InternetOpenUrl", "InternetConnect", "InternetReadFile",
        "InternetWriteFile", "InternetSetOption", "HttpOpenRequest", "HttpSendRequest", "HttpSendRequestEx",
        "HttpAddRequestHeaders", "HttpQueryInfo", "URLDownloadToFile", "URLDownloadToCacheFile",
        "URLOpenBlockingStream", "URLOpenStream", "WinHttpOpen", "WinHttpConnect", "WinHttpOpenRequest",
        "WinHttpSendRequest", "WinHttpReceiveResponse", "WinHttpReadData", "WinHttpWriteData", "FtpPutFile",
        "FtpGetFile", "FtpOpenFile", "FtpSetCurrentDirectory", "DnsQuery", "DnsQueryEx", "WNetAddConnection2",
        "IcmpSendEcho", "ObtainUserAgentString",
    }),
    "crypto": frozenset({
        "CryptEncrypt", "CryptDecrypt", "CryptGenKey", "CryptDeriveKey", "CryptImportKey", "CryptExportKey",
        "CryptAcquireContext", "CryptCreateHash", "CryptHashData", "CryptGenRandom", "CryptStringToBinary",
        "CryptBinaryToString", "BCryptEncrypt", "BCryptDecrypt", "BCryptGenerateSymmetricKey",
        "BCryptImportKeyPair", "BCryptImportKey", "BCryptOpenAlgorithmProvider", "BCryptGenRandom", "NCryptEncrypt",
        "NCryptDecrypt", "CryptProtectData", "SystemFunction032", "SystemFunction033", "SystemFunction036",
        "SystemFunction040", "SystemFunction041",
    }),
    "credential_access": frozenset({
        "CryptUnprotectData", "LsaRetrievePrivateData", "CredEnumerate", "CredRead", "LsaEnumerateLogonSessions",
        "LsaGetLogonSessionData", "SamConnect", "SamOpenDomain", "SamOpenUser", "SamQueryInformationUser",
        "MiniDumpWriteDump", "VaultEnumerateItems", "VaultGetItem", "VaultEnumerateVaults", "PStoreCreateInstance",
        "CredUIPromptForCredentials", "CredUIPromptForWindowsCredentials", "LsaCallAuthenticationPackage",
    }),
    "persistence": frozenset({
        "CreateService", "ChangeServiceConfig", "ChangeServiceConfig2", "NetScheduleJobAdd",
        "RegisterServiceProcess",
    }),
    "registry": frozenset({
        "RegSetValueEx", "RegSetValue", "RegSetKeyValue", "RegCreateKeyEx", "RegCreateKey", "RegDeleteKey",
        "RegDeleteKeyEx", "RegDeleteValue", "RegDeleteTree", "NtSetValueKey", "SHSetValue", "SHDeleteKey",
        "RegLoadKey", "RegSaveKey", "RegSaveKeyEx", "RegReplaceKey", "RegRestoreKey",
    }),
    "execution": frozenset({
        "WinExec", "ShellExecute", "ShellExecuteEx", "CreateProcessAsUser", "CreateProcessWithLogon",
        "CreateProcessWithToken", "system", "_wsystem", "_popen", "_wpopen", "NtCreateUserProcess",
        "NtCreateProcess", "NtCreateProcessEx", "RtlCreateUserProcess", "CreateProcess",
    }),
    "privilege": frozenset({
        "AdjustTokenPrivileges", "LookupPrivilegeValue", "ImpersonateLoggedOnUser", "DuplicateToken",
        "DuplicateTokenEx", "SetThreadToken", "ImpersonateNamedPipeClient", "LogonUser", "NtSetInformationToken",
        "RtlAdjustPrivilege", "NtAdjustPrivilegesToken", "ImpersonateSelf", "NtImpersonateThread",
    }),
    "evasion": frozenset({
        "SetFileTime", "NtDelayExecution", "RtlDecompressBuffer", "RtlDecompressBufferEx", "VirtualProtect",
        "NtProtectVirtualMemory", "FlushInstructionCache", "SetProcessMitigationPolicy", "NtSetInformationProcess",
        "RtlSetProcessIsCritical", "GetSystemFirmwareTable", "EnumSystemFirmwareTables", "NtQuerySystemInformation",
        "SetFileInformationByHandle", "NtSetInformationFile",
    }),
    "discovery": frozenset({
        "GetComputerName", "GetComputerNameEx", "GetUserName", "GetUserNameEx", "RtlGetVersion",
        "GetAdaptersInfo", "GetAdaptersAddresses", "GetIpNetTable", "GetExtendedTcpTable", "GetTcpTable",
        "NetShareEnum", "NetServerEnum", "NetUserEnum", "NetLocalGroupGetMembers", "NetGroupGetUsers",
        "NetWkstaGetInfo", "CreateToolhelp32Snapshot", "Process32First", "Process32Next", "EnumProcesses",
        "EnumProcessModules", "Module32First", "Module32Next", "Thread32First", "Thread32Next", "GetLogicalDrives",
        "GetLogicalDriveStrings", "FindFirstVolume", "GetVolumeInformation", "WTSEnumerateSessions",
        "WTSEnumerateProcesses", "GetKeyboardLayoutList", "gethostname", "GetIpAddrTable", "NetGetJoinInformation",
        "DsGetDcName",
    }),
    "service": frozenset({
        "OpenSCManager", "CreateService", "StartService", "ControlService", "DeleteService", "ChangeServiceConfig",
        "ChangeServiceConfig2",
    }),
    "kernel": frozenset({
        "NtLoadDriver", "NtUnloadDriver", "MmGetSystemRoutineAddress", "PsSetCreateProcessNotifyRoutine",
        "PsSetCreateProcessNotifyRoutineEx", "PsSetLoadImageNotifyRoutine", "PsSetCreateThreadNotifyRoutine",
        "ObRegisterCallbacks", "CmRegisterCallback", "CmRegisterCallbackEx", "KeStackAttachProcess",
        "PsLookupProcessByProcessId", "MmCopyVirtualMemory", "KeInsertQueueApc", "KeInitializeApc",
        "MmMapIoSpace", "IoCreateDriver",
    }),
    "impact": frozenset({
        "InitiateSystemShutdown", "InitiateSystemShutdownEx", "ExitWindowsEx", "NtShutdownSystem",
        "NtRaiseHardError", "InitiateShutdown",
    }),
}

_API_TO_CATEGORIES: dict[str, list[str]] = {}
for _cat, _names in SUSPICIOUS_APIS.items():
    for _n in _names:
        _API_TO_CATEGORIES.setdefault(_n, []).append(_cat)


def normalize_api(name: str) -> str:
    """Strip the ANSI/wide suffix and map ``Zw`` to ``Nt`` (``CreateProcessW`` -> ``CreateProcess``)."""
    if not name:
        return ""
    if name.startswith("Zw") and len(name) > 3 and name[2].isupper():
        name = "Nt" + name[2:]
    if name.endswith(("_A", "_W")):
        name = name[:-2]
    if name in _API_TO_CATEGORIES:
        return name
    if len(name) > 3 and name[-1] in "AW" and name[:-1] in _API_TO_CATEGORIES:
        return name[:-1]
    return name


def api_categories(name: str) -> list[str]:
    """Suspicious-API categories of an imported/resolved function name ([] when harmless)."""
    return _API_TO_CATEGORIES.get(normalize_api(name), [])


#: every suspicious API (normalised names) - used by the strings plugin for dynamically resolved APIs
ALL_SUSPICIOUS_APIS = frozenset(_API_TO_CATEGORIES)

#: lowercase section name -> packer / protector
PACKER_SECTIONS: dict[str, str] = {
    "upx0": "UPX", "upx1": "UPX", "upx2": "UPX", "upx3": "UPX", ".upx0": "UPX", ".upx1": "UPX", ".upx2": "UPX",
    ".aspack": "ASPack", ".adata": "ASPack", ".asdata": "ASPack",
    ".themida": "Themida", ".winlice": "WinLicense", ".taggant": "Themida/WinLicense",
    ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".vmp2": "VMProtect", ".vmp3": "VMProtect",
    ".mpress1": "MPRESS", ".mpress2": "MPRESS",
    "pec2": "PECompact", "pec2to": "PECompact", "pec2mo": "PECompact", "pecompact2": "PECompact",
    ".petite": "Petite", "petite": "Petite",
    ".nsp0": "NsPack", ".nsp1": "NsPack", ".nsp2": "NsPack", "nsp0": "NsPack", "nsp1": "NsPack", "nsp2": "NsPack",
    "mew": "MEW", ".mew": "MEW",
    ".enigma1": "Enigma Protector", ".enigma2": "Enigma Protector",
    "kkrunchy": "kkrunchy",
    ".yp": "Y0da Protector", ".y0da": "Y0da Protector", ".yoda": "Y0da Protector",
    ".rlpack": "RLPack", ".packed": "RLPack",
    ".upack": "Upack", "bydwing": "Upack",
    ".perplex": "Perplex PE-Protector", ".spack": "Simple Pack", ".svkp": "SVKP", ".boom": "The Boomerang",
    ".ccg": "CCG Packer", "bitarts": "Crunch", ".neolit": "NeoLite", ".neolite": "NeoLite", "pebundle": "PEBundle",
    "pelock": "PELock", ".pelock": "PELock", ".shrink1": "Shrinker", ".shrink2": "Shrinker", ".shrink3": "Shrinker",
    ".wwpack": "WWPack32", ".wwp32": "WWPack32", ".sforce3": "StarForce", ".epack": "EPack", "procrypt": "ProCrypt",
    ".mackt": "ImpRec rebuilt", ".mpress": "MPRESS", ".packer": "generic packer", ".pec": "PECompact",
    ".pec1": "PECompact", ".pec2": "PECompact", ".imports": "generic packer/protector", ".stub": "generic stub",
    "fsg!": "FSG", ".exe32": "ExeCryptor", ".ecrypt": "ExeCryptor", ".pklstb": "PKLite",
}

#: section names of installers / bundlers (not packers)
BUNDLER_SECTIONS: dict[str, str] = {".ndata": "NSIS installer", ".wixburn": "WiX Burn bundle"}

_KNOWN = """
.text .rdata .data .pdata .rsrc .reloc .idata .edata .tls .bss .crt .CRT .didat .gfids .giats .gljmp .00cfg
.xdata .sxdata .debug .orpc .imrsiv .mrdata .fptable .apiset .nep .tPolicy .detourc .detourd .isoapis .drt
.trace .sdbid .retplne .voltbl .rodata .eh_fram .eh_frame .textbss .stab .stabstr .symtab .buildid .cormeta
.sbss .sdata .srdata .shared .msvcjmc .cfguard .gehcont .itext .tsustub .tsuarch .hexpthk .a64xrm .rtc .data1
.CLR_UAQ .nv_fatb .nvFatBi .qtmetad .gnu_deb .rossym .ndata .wixburn .gxfg .ctors .dtors .jcr .init .fini
.lpdata .wpp_sf .bootdat .krnldat .bcrypt_ .nls .mixcrt .pdata_ .rodata1 .tbss .tdata .init_array .fini_array
.text0 .text1 .text2 .code .const .tracesup .cpdata .kpdata .sdbid .appcomp .sbat .vlt .rodatax
CODE DATA BSS INIT PAGE GFIDS _RDATA _wpp_sf fothk minATL RT_CODE RT_DATA RT_BSS RT_CONST KVASCODE ALMOSTRO
CACHEALI CFGRO PROTDATA POOLCODE TRACESUP KSCP DRVPRX MINIEX TRNS ZEROPAGE TABLERO MIRRDATA nlsdata FUNCTBL
TRANSIT cachelin IPPCODE IPPDATA INITKDBG INITDATA NONPAGED NONPAGE .icode .vmfunc .zdata ENCLAVE
"""
#: section names used by common compilers / linkers / Windows components
KNOWN_SECTIONS = frozenset(_KNOWN.split())
_KNOWN_LOWER = frozenset(n.lower() for n in KNOWN_SECTIONS)
#: name patterns of benign sections (GCC long names, grouped COFF sections, kernel paging sections...)
KNOWN_SECTION_RE = re.compile(
    r"^(?:/\d+|\.debug_\w*|\.idata\$\w*|\.text\$\w*|\.data\$\w*|\.rdata\$\w*|\.CRT\$\w*|\.tls\$\w*|PAGE\w*|INIT\w*|"
    r"Pad\d+|\.rsrc\$\d+|\.zdebug\w*|\.gnu\.\w+|\.note\.\w+|\.go\.\w+|\.llvm\w*|_\w+_sf|\.idata\d?|\.p?data\d)$")


def is_known_section(name: str) -> bool:
    return name in KNOWN_SECTIONS or name.lower() in _KNOWN_LOWER or bool(KNOWN_SECTION_RE.match(name))


#: .NET obfuscator markers (type/attribute names in the #Strings heap)
DOTNET_OBFUSCATORS: dict[bytes, str] = {
    b"ConfusedByAttribute": "ConfuserEx",
    b"ConfuserEx": "ConfuserEx",
    b"SmartAssembly.Attributes": "SmartAssembly",
    b"PoweredByAttribute": "SmartAssembly",
    b"DotfuscatorAttribute": "Dotfuscator",
    b"Eazfuscator": "Eazfuscator.NET",
    b"BabelObfuscatorAttribute": "Babel Obfuscator",
    b"BabelAttribute": "Babel Obfuscator",
    b"CryptoObfuscator": "Crypto Obfuscator",
    b"ObfuscatedByGoliath": "Goliath .NET",
    b"Xenocode.Client.Attributes": "Xenocode",
    b"NETReactorAttribute": ".NET Reactor",
    b"DNGuard": "DNGuard",
    b"Agile.NET": "Agile.NET",
    b"YanoAttribute": "Yano",
}

#: (marker bytes, name) for installers / bundlers / script compilers - only markers specific enough
#: not to occur in the application-compatibility string tables of system DLLs
BUNDLER_MARKERS: list[tuple[bytes, str]] = [
    (b"\xef\xbe\xad\xdeNullsoftInst", "NSIS installer"),
    (b"Inno Setup Setup Data (", "Inno Setup installer"),
    (b"InnoSetupLdrWindow", "Inno Setup installer"),
    (b"MEI\x0c\x0b\x0a\x0b\x0e", "PyInstaller bundle"),
    (b"PYTHONSCRIPT", "py2exe bundle"),
    (b"AU3!EA06", "AutoIt compiled script"),
    (b">>>AUTOIT SCRIPT<<<", "AutoIt compiled script"),
    (b"WixBundleManifest", "WiX Burn bundle"),
    (b";!@Install@!UTF-8!", "7-Zip SFX"),
]

#: (marker bytes, hint) for compilers / languages
COMPILER_MARKERS: list[tuple[bytes, str]] = [
    (b"Go build ID:", "Go"),
    (b"runtime.gopanic", "Go"),
    (b"/rustc/", "Rust"),
    (b"rust_panic", "Rust"),
    (b"MSVBVM60.DLL", "Visual Basic 6"),
    (b"msvbvm60.dll", "Visual Basic 6"),
    (b"Embarcadero Delphi", "Delphi"),
    (b"Borland Delphi", "Delphi"),
    (b"SOFTWARE\\Borland\\Delphi", "Delphi"),
    (b"FastMM Borland Edition", "Delphi"),
    (b"Mingw-w64 runtime failure", "MinGW (GCC)"),
    (b"GCC: (GNU)", "GCC"),
    (b"libgcc_s_dw2-1.dll", "MinGW (GCC)"),
    (b"@nimMain", "Nim"),
    (b"PureBasic", "PureBasic"),
    (b"AutoHotkey", "AutoHotkey"),
    (b"Qt5Core.dll", "Qt 5"),
    (b"Qt6Core.dll", "Qt 6"),
]

#: subsystem id -> short name (consistent with adapt.core.filetypes)
SUBSYSTEMS = {
    0: "unknown", 1: "native", 2: "GUI", 3: "console", 5: "OS/2 console", 7: "POSIX console",
    8: "native Win9x driver", 9: "Windows CE GUI", 10: "EFI application", 11: "EFI boot service driver",
    12: "EFI runtime driver", 13: "EFI ROM", 14: "Xbox", 16: "Windows boot application",
}

#: section characteristics flag -> short name
SECTION_FLAGS = [
    (0x00000020, "CODE"), (0x00000040, "INITIALIZED_DATA"), (0x00000080, "UNINITIALIZED_DATA"),
    (0x02000000, "DISCARDABLE"), (0x04000000, "NOT_CACHED"), (0x08000000, "NOT_PAGED"), (0x10000000, "SHARED"),
    (0x20000000, "EXECUTE"), (0x40000000, "READ"), (0x80000000, "WRITE"),
]

#: DLL characteristics flag -> short name
DLL_CHARACTERISTICS = [
    (0x0020, "HIGH_ENTROPY_VA"), (0x0040, "DYNAMIC_BASE"), (0x0080, "FORCE_INTEGRITY"), (0x0100, "NX_COMPAT"),
    (0x0200, "NO_ISOLATION"), (0x0400, "NO_SEH"), (0x0800, "NO_BIND"), (0x1000, "APPCONTAINER"),
    (0x2000, "WDM_DRIVER"), (0x4000, "GUARD_CF"), (0x8000, "TERMINAL_SERVER_AWARE"),
]

#: well known resource type ids (fallback when pefile does not know the id)
RESOURCE_TYPES = {
    1: "RT_CURSOR", 2: "RT_BITMAP", 3: "RT_ICON", 4: "RT_MENU", 5: "RT_DIALOG", 6: "RT_STRING", 7: "RT_FONTDIR",
    8: "RT_FONT", 9: "RT_ACCELERATOR", 10: "RT_RCDATA", 11: "RT_MESSAGETABLE", 12: "RT_GROUP_CURSOR",
    14: "RT_GROUP_ICON", 16: "RT_VERSION", 17: "RT_DLGINCLUDE", 19: "RT_PLUGPLAY", 20: "RT_VXD",
    21: "RT_ANICURSOR", 22: "RT_ANIICON", 23: "RT_HTML", 24: "RT_MANIFEST",
}
