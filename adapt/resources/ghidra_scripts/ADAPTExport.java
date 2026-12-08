//Exports functions, API cross-references, referenced strings, decompiled code and
//YARA byte patterns of the current program as JSON. Used by ADAPT's "ghidra" plugin.
//
//Headless usage:
//  analyzeHeadless <projDir> <projName> -import <file> -scriptPath <dir>
//      -postScript ADAPTExport.java <output.json> [key:value ...]
//Keys: max_functions, max_decompile, max_strings, max_byte_patterns, pattern_bytes,
//      decompile_timeout (seconds per function), max_calls, deadline_ms (epoch ms).
//Arguments use key:value (not key=value) because cmd.exe splits batch arguments at '='.
//Decompiled functions are written to <output dir>/decompiled/<name>_<address>.c.
//The JSON file is rewritten after every phase so a killed run still leaves partial data.
//@category ADAPT
//@runtime Java

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.DecompiledFunction;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.framework.Application;
import ghidra.program.database.mem.AddressSourceInfo;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.InstructionPrototype;
import ghidra.program.model.lang.Mask;
import ghidra.program.model.lang.OperandType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.reloc.Relocation;
import ghidra.program.model.reloc.RelocationTable;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;

public class ADAPTExport extends HeadlessScript {

    private static final String EXPORT_VERSION = "1.0";

    // ------------------------------------------------------------------ options
    private int maxFunctions = 3000;
    private int maxDecompile = 25;
    private int maxStrings = 2000;
    private int maxPatterns = 12;
    private int patternBytes = 32;
    private int decompileTimeout = 30;
    private int maxCalls = 50;
    private long deadline = Long.MAX_VALUE;

    // pattern quality limits
    private static final int MIN_FIXED_BYTES = 12;
    private static final double MAX_WILDCARD_RATIO = 0.40;
    private static final int MIN_INFORMATIVE_BYTES = 8;
    private static final int MIN_DISTINCT_BYTES = 6;
    private static final int MAX_PATTERN_ATTEMPTS = 800;

    // -------------------------------------------------------------------- state
    private final Map<String, Object> result = new LinkedHashMap<>();
    private final List<Object> warnings = new ArrayList<>();
    private final Map<String, Object> truncated = new LinkedHashMap<>();
    private final Map<String, Object> timings = new LinkedHashMap<>();
    private File outFile;
    private File decompDir;
    private long startMs;
    private boolean deadlineHit = false;
    private String ghidraVersion = "";

    private Listing listing;
    private FunctionManager fm;
    private ReferenceManager rm;
    private SymbolTable st;
    private Memory mem;
    private boolean x86;

    /** imported API name -> entry points of functions referencing it */
    private final Map<String, Set<Address>> apiUsers = new TreeMap<>();
    /** function entry -> imported API names referenced by it */
    private final Map<Address, Set<String>> funcApis = new HashMap<>();
    /** external address / IAT slot / thunk entry -> API name */
    private final Map<Address, String> apiAddresses = new HashMap<>();
    private final Set<Address> entryPoints = new HashSet<>();
    private final List<FInfo> infos = new ArrayList<>();
    private final Map<Address, FInfo> infoByEntry = new HashMap<>();

    private static final class FInfo {
        Function f;
        Address entry;
        String name;
        long size;
        int score;
        boolean library;
        boolean entryPoint;
        /** contains well-known MSVC runtime constants (compiler-generated CRT code), lazily computed */
        Boolean runtime;
        List<String> suspicious = new ArrayList<>();
    }

    // ----------------------------------------------------- suspicious API table
    private static final Map<String, String> SUSPICIOUS = new HashMap<>();
    private static final Map<String, Integer> WEIGHTS = new HashMap<>();

    private static void api(String category, int weight, String... names) {
        WEIGHTS.put(category, weight);
        for (String n : names) {
            SUSPICIOUS.put(n.toLowerCase(Locale.ROOT), category);
        }
    }

    static {
        api("injection", 5, "VirtualAllocEx", "VirtualProtectEx", "WriteProcessMemory",
            "CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx", "ZwCreateThreadEx",
            "RtlCreateUserThread", "QueueUserAPC", "QueueUserAPC2", "NtQueueApcThread", "ZwQueueApcThread",
            "NtQueueApcThreadEx", "NtWriteVirtualMemory", "ZwWriteVirtualMemory", "NtAllocateVirtualMemory",
            "ZwAllocateVirtualMemory", "NtMapViewOfSection", "ZwMapViewOfSection", "NtCreateSection",
            "ZwCreateSection", "MapViewOfFile2", "MapViewOfFileNuma2");
        api("process_hollowing", 5, "NtUnmapViewOfSection", "ZwUnmapViewOfSection", "SetThreadContext",
            "Wow64SetThreadContext", "NtSetContextThread", "ZwSetContextThread", "GetThreadContext",
            "Wow64GetThreadContext", "NtGetContextThread", "NtResumeThread", "ZwResumeThread");
        api("keylogging", 5, "SetWindowsHookEx", "GetAsyncKeyState", "GetKeyboardState",
            "RegisterRawInputDevices", "GetRawInputData", "AttachThreadInput", "RegisterHotKey");
        api("download", 4, "URLDownloadToFile", "URLDownloadToCacheFile", "URLOpenStream",
            "URLOpenBlockingStream", "InternetOpenUrl", "WinHttpReadData", "InternetReadFile");
        api("network", 2, "InternetOpen", "InternetConnect", "InternetWriteFile", "InternetCrackUrl",
            "HttpOpenRequest", "HttpSendRequest", "HttpSendRequestEx", "HttpAddRequestHeaders",
            "FtpPutFile", "FtpGetFile", "FtpOpenFile", "WinHttpOpen", "WinHttpConnect", "WinHttpOpenRequest",
            "WinHttpSendRequest", "WinHttpReceiveResponse", "WinHttpWriteData", "WSAStartup", "WSASocket",
            "WSAConnect", "WSASend", "WSARecv", "socket", "connect", "bind", "listen", "accept", "send", "recv",
            "sendto", "recvfrom", "gethostbyname", "getaddrinfo", "GetAddrInfo", "GetAddrInfoEx", "DnsQuery",
            "DnsQuery_", "DnsQueryEx", "inet_addr", "WNetAddConnection2", "NetShareEnum");
        api("execution", 2, "CreateProcess", "CreateProcessAsUser", "CreateProcessWithLogon",
            "CreateProcessWithToken", "CreateProcessInternal", "NtCreateUserProcess", "NtCreateProcess",
            "NtCreateProcessEx", "WinExec", "ShellExecute", "ShellExecuteEx", "system", "wsystem", "popen",
            "wpopen");
        api("registry_persistence", 3, "RegSetValue", "RegSetValueEx", "RegSetKeyValue", "RegCreateKey",
            "RegCreateKeyEx", "RegCreateKeyTransacted", "NtSetValueKey", "ZwSetValueKey", "NtCreateKey",
            "ZwCreateKey", "SHSetValue", "SHRegSetUSValue", "RegLoadKey", "RegReplaceKey", "RegRestoreKey");
        api("services", 4, "CreateService", "OpenSCManager", "StartService", "ChangeServiceConfig",
            "ChangeServiceConfig2", "ControlService", "DeleteService", "OpenService");
        api("crypto", 2, "CryptEncrypt", "CryptDecrypt", "CryptGenKey", "CryptDeriveKey", "CryptImportKey",
            "CryptExportKey", "CryptAcquireContext", "CryptCreateHash", "CryptHashData", "BCryptEncrypt",
            "BCryptDecrypt", "BCryptGenerateSymmetricKey", "BCryptImportKey", "BCryptImportKeyPair",
            "BCryptOpenAlgorithmProvider", "BCryptDeriveKey", "NCryptEncrypt", "NCryptDecrypt",
            "CryptStringToBinary", "CryptBinaryToString", "RtlEncryptMemory", "RtlDecryptMemory",
            "SystemFunction032", "SystemFunction033");
        api("credential_access", 4, "CryptUnprotectData", "CredEnumerate", "CredRead",
            "LsaRetrievePrivateData", "SamConnect", "SamOpenDomain", "MiniDumpWriteDump", "LogonUser",
            "LsaEnumerateLogonSessions", "LsaGetLogonSessionData");
        api("anti_debug", 3, "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
            "ZwQueryInformationProcess", "NtSetInformationThread", "ZwSetInformationThread",
            "NtQuerySystemInformation", "ZwQuerySystemInformation", "NtQueryObject", "DebugActiveProcess",
            "BlockInput", "NtYieldExecution");
        api("debug_output", 1, "OutputDebugString");
        api("privilege", 3, "AdjustTokenPrivileges", "LookupPrivilegeValue", "ImpersonateLoggedOnUser",
            "DuplicateToken", "DuplicateTokenEx", "SetTokenInformation", "NtAdjustPrivilegesToken",
            "RtlAdjustPrivilege", "ImpersonateNamedPipeClient");
        api("system_impact", 3, "ExitWindowsEx", "InitiateSystemShutdown", "InitiateSystemShutdownEx",
            "NtRaiseHardError", "NtShutdownSystem", "SetSystemPowerState");
        api("driver", 4, "NtLoadDriver", "ZwLoadDriver");
        api("memory", 2, "VirtualAlloc", "VirtualProtect", "NtProtectVirtualMemory", "ZwProtectVirtualMemory",
            "VirtualAlloc2");
        api("process_discovery", 1, "CreateToolhelp32Snapshot", "Process32First", "Process32Next",
            "Module32First", "Module32Next", "Thread32First", "Thread32Next", "EnumProcesses",
            "EnumProcessModules", "EnumProcessModulesEx");
        api("dynamic_loading", 1, "LoadLibrary", "LoadLibraryEx", "GetProcAddress", "LdrLoadDll",
            "LdrGetProcedureAddress", "LdrGetProcedureAddressForCaller");
        api("input_capture", 1, "GetForegroundWindow", "GetWindowText", "GetKeyState", "MapVirtualKey",
            "GetClipboardData", "SetClipboardData", "BitBlt", "PrintWindow");
    }

    private static final Set<String> MAIN_NAMES = new HashSet<>(Arrays.asList("entry", "main", "wmain",
        "WinMain", "wWinMain", "DllMain", "DllEntryPoint", "DriverEntry", "ServiceMain", "_main", "_wmain",
        "_WinMain@16", "_wWinMain@16"));

    private static final String[] LIBRARY_TOKENS = { "crt", "security", "rtc_", "guard", "chkstk", "alloca",
        "seh_", "eh_prolog", "eh_epilog", "gsfailure", "gshandler", "except", "initterm", "atexit", "onexit",
        "purecall", "invalid_parameter", "memset", "memcpy", "memmove", "memcmp", "strlen", "wcslen",
        "strcmp", "wcscmp", "strncmp", "wcsncmp", "strcpy", "wcscpy", "strncpy", "wcsncpy", "operator",
        "std::", "type_info", "dllmain_", "fastfail", "raise_security", "debugger_hook", "capture_previous",
        "unhandled", "terminate", "_cfg", "cfg_", "dispatch_icall", "vcrt", "acrt", "locale", "printf",
        "scanf", "malloc", "calloc", "realloc", "unwind@", "catch@", "catch_all", "tls_callback",
        "report_rangecheck", "get_startup", "scrt", "isa_available", "fpreset", "setusermatherr",
        "matherr", "pre_c_init", "pre_cpp_init", "app_type", "heap_", "lock_", "unlock_" };

    private static final Set<String> LIBRARY_EXACT = new HashSet<>(Arrays.asList("free", "delete",
        "new", "abort", "exit", "rand", "srand", "qsort", "bsearch"));

    private static final Set<String> STACK_REGS = new HashSet<>(Arrays.asList("RSP", "ESP", "SP"));
    private static final Set<String> FRAME_REGS = new HashSet<>(Arrays.asList("RSP", "ESP", "SP", "RBP",
        "EBP", "BP", "R11"));

    /** Constants that only appear in compiler runtime code (identical in every MSVC binary). */
    private static final Set<Long> RUNTIME_CONSTANTS = new HashSet<>(Arrays.asList(
        0xBB40E64EL, 0x44BF19B1L, 0x2B992DDFA232L, 0xFFFFD466D2205DCDL, // default /GS cookie values
        0xE06D7363L, 0x19930520L, 0x19930521L, 0x19930522L,             // MSVC C++ exception code / EH magic
        0xC0000409L, 0xC0000417L));                                      // GS failure / invalid CRT parameter

    // ====================================================================== run
    @Override
    public void run() throws Exception {
        startMs = System.currentTimeMillis();
        parseArgs();
        listing = currentProgram.getListing();
        fm = currentProgram.getFunctionManager();
        rm = currentProgram.getReferenceManager();
        st = currentProgram.getSymbolTable();
        mem = currentProgram.getMemory();
        x86 = currentProgram.getLanguage().getProcessor().toString().equalsIgnoreCase("x86");
        try {
            ghidraVersion = Application.getApplicationVersion();
        }
        catch (Exception e) {
            ghidraVersion = "";
        }

        result.put("adapt_export_version", EXPORT_VERSION);
        result.put("status", "partial");
        result.put("phase", "start");
        result.put("ghidra_version", ghidraVersion);
        result.put("analysis_timed_out", analysisTimedOut());
        result.put("warnings", warnings);
        result.put("truncated", truncated);
        result.put("timings", timings);
        result.put("options", optionsMap());

        long t = System.currentTimeMillis();
        try {
            exportProgram();
        }
        catch (Exception e) {
            warn("program information failed: " + e);
        }
        try {
            collectApiReferences();
        }
        catch (Exception e) {
            warn("API reference analysis failed: " + e);
        }
        try {
            exportFunctions();
        }
        catch (Exception e) {
            warn("function export failed: " + e);
        }
        try {
            exportStrings();
        }
        catch (Exception e) {
            warn("string export failed: " + e);
        }
        timings.put("basic_ms", System.currentTimeMillis() - t);
        result.put("phase", "basic");
        writeJson();
        println("ADAPTExport: basic export done (" + infos.size() + " functions)");

        List<FInfo> decompiled = new ArrayList<>();
        t = System.currentTimeMillis();
        try {
            decompiled = exportDecompiled();
        }
        catch (Exception e) {
            warn("decompilation failed: " + e);
        }
        timings.put("decompile_ms", System.currentTimeMillis() - t);
        result.put("phase", "decompiled");
        writeJson();
        println("ADAPTExport: decompiled " + decompiled.size() + " functions");

        t = System.currentTimeMillis();
        try {
            exportPatterns(decompiled);
        }
        catch (Exception e) {
            warn("byte pattern extraction failed: " + e);
        }
        timings.put("patterns_ms", System.currentTimeMillis() - t);
        result.put("phase", "done");
        result.put("deadline_reached", deadlineHit);
        result.put("status", (deadlineHit || Boolean.TRUE.equals(result.get("analysis_timed_out")))
                ? "partial" : "complete");
        writeJson();
        println("ADAPTExport: finished in " + (System.currentTimeMillis() - startMs) + " ms -> " + outFile);
    }

    // ================================================================ arguments
    private void parseArgs() throws Exception {
        String[] args = getScriptArgs();
        if (args == null || args.length == 0) {
            if (isRunningHeadless()) {
                throw new IllegalArgumentException(
                    "usage: ADAPTExport.java <output.json> [key:value ...]");
            }
            outFile = askFile("ADAPT export: JSON output file", "Export");
        }
        else {
            outFile = new File(args[0]);
            for (int i = 1; i < args.length; i++) {
                String a = args[i];
                int c = a.indexOf(':');
                if (c <= 0) {
                    continue;
                }
                String k = a.substring(0, c).trim().toLowerCase(Locale.ROOT);
                String v = a.substring(c + 1).trim();
                try {
                    switch (k) {
                        case "max_functions":
                            maxFunctions = clamp(Integer.parseInt(v), 0, 1000000);
                            break;
                        case "max_decompile":
                            maxDecompile = clamp(Integer.parseInt(v), 0, 100000);
                            break;
                        case "max_strings":
                            maxStrings = clamp(Integer.parseInt(v), 0, 1000000);
                            break;
                        case "max_byte_patterns":
                            maxPatterns = clamp(Integer.parseInt(v), 0, 10000);
                            break;
                        case "pattern_bytes":
                            patternBytes = clamp(Integer.parseInt(v), 16, 256);
                            break;
                        case "decompile_timeout":
                            decompileTimeout = clamp(Integer.parseInt(v), 1, 3600);
                            break;
                        case "max_calls":
                            maxCalls = clamp(Integer.parseInt(v), 1, 10000);
                            break;
                        case "deadline_ms":
                            deadline = Long.parseLong(v);
                            break;
                        default:
                            warn("unknown option " + k);
                    }
                }
                catch (NumberFormatException e) {
                    warn("invalid value for " + k + ": " + v);
                }
            }
        }
        outFile = outFile.getAbsoluteFile();
        File dir = outFile.getParentFile();
        if (dir != null) {
            dir.mkdirs();
        }
        decompDir = new File(dir, "decompiled");
    }

    private Map<String, Object> optionsMap() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("max_functions", maxFunctions);
        m.put("max_decompile", maxDecompile);
        m.put("max_strings", maxStrings);
        m.put("max_byte_patterns", maxPatterns);
        m.put("pattern_bytes", patternBytes);
        m.put("decompile_timeout", decompileTimeout);
        m.put("max_calls", maxCalls);
        m.put("deadline_ms", deadline == Long.MAX_VALUE ? 0L : deadline);
        return m;
    }

    private static int clamp(int v, int lo, int hi) {
        return Math.max(lo, Math.min(hi, v));
    }

    private boolean analysisTimedOut() {
        if (!isRunningHeadless()) {
            return false;
        }
        try {
            return analysisTimeoutOccurred();
        }
        catch (Exception e) {
            return false;
        }
    }

    private boolean timeUp() {
        if (deadlineHit) {
            return true;
        }
        if (System.currentTimeMillis() > deadline || (monitor != null && monitor.isCancelled())) {
            deadlineHit = true;
            return true;
        }
        return false;
    }

    private void warn(String msg) {
        if (warnings.size() < 100) {
            warnings.add(msg);
        }
        println("ADAPTExport warning: " + msg);
    }

    // ================================================================== program
    private void exportProgram() {
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("name", currentProgram.getName());
        p.put("language", currentProgram.getLanguageID().getIdAsString());
        p.put("processor", currentProgram.getLanguage().getProcessor().toString());
        p.put("bits", currentProgram.getLanguage().getLanguageDescription().getSize());
        p.put("endian", currentProgram.getLanguage().isBigEndian() ? "big" : "little");
        p.put("compiler", currentProgram.getCompiler());
        p.put("compiler_spec", currentProgram.getCompilerSpec().getCompilerSpecID().getIdAsString());
        p.put("image_base", hex(currentProgram.getImageBase()));
        p.put("format", currentProgram.getExecutableFormat());
        p.put("pointer_size", currentProgram.getDefaultPointerSize());
        p.put("md5", currentProgram.getExecutableMD5());
        p.put("sha256", currentProgram.getExecutableSHA256());
        List<Object> eps = new ArrayList<>();
        AddressIterator it = st.getExternalEntryPointIterator();
        while (it.hasNext()) {
            Address a = it.next();
            entryPoints.add(a);
            if (eps.size() < 200) {
                eps.add(hex(a));
            }
        }
        p.put("entry_points", eps);
        List<Object> blocks = new ArrayList<>();
        for (MemoryBlock b : mem.getBlocks()) {
            if (blocks.size() >= 64) {
                break;
            }
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("name", b.getName());
            m.put("start", hex(b.getStart()));
            m.put("size", b.getSize());
            m.put("permissions", (b.isRead() ? "r" : "-") + (b.isWrite() ? "w" : "-") +
                (b.isExecute() ? "x" : "-"));
            m.put("initialized", b.isInitialized());
            blocks.add(m);
        }
        p.put("memory_blocks", blocks);
        result.put("program", p);
    }

    // ============================================================ API references
    private void collectApiReferences() {
        SymbolIterator it = st.getExternalSymbols();
        int imported = 0;
        while (it.hasNext()) {
            Symbol s = it.next();
            String api = s.getName();
            if (api == null || api.isEmpty()) {
                continue;
            }
            imported++;
            Set<Address> users = apiUsers.computeIfAbsent(api, k -> new LinkedHashSet<>());
            Deque<Address> work = new ArrayDeque<>();
            Set<Address> seen = new HashSet<>();
            work.add(s.getAddress());
            int steps = 0;
            while (!work.isEmpty() && steps++ < 512) {
                Address target = work.poll();
                if (!seen.add(target)) {
                    continue;
                }
                apiAddresses.putIfAbsent(target, api);
                ReferenceIterator refs = rm.getReferencesTo(target);
                int n = 0;
                while (refs.hasNext() && n++ < 4096) {
                    Reference r = refs.next();
                    Address from = r.getFromAddress();
                    if (from == null || !from.isMemoryAddress()) {
                        continue;
                    }
                    Function f = fm.getFunctionContaining(from);
                    if (f != null) {
                        if (f.isThunk()) {
                            work.add(f.getEntryPoint());
                        }
                        else {
                            users.add(f.getEntryPoint());
                            funcApis.computeIfAbsent(f.getEntryPoint(), k -> new TreeSet<>()).add(api);
                        }
                    }
                    else if (listing.getInstructionAt(from) == null) {
                        // pointer (IAT slot, pointer table): follow the references to it
                        work.add(from);
                    }
                }
            }
        }
        result.put("imported_symbol_count", imported);
    }

    // ================================================================ functions
    private void exportFunctions() {
        int total = 0;
        int thunks = 0;
        FunctionIterator it = fm.getFunctions(true);
        while (it.hasNext()) {
            Function f = it.next();
            total++;
            if (f.isThunk()) {
                thunks++;
                continue;
            }
            FInfo fi = new FInfo();
            fi.f = f;
            fi.entry = f.getEntryPoint();
            fi.name = f.getName();
            fi.size = f.getBody().getNumAddresses();
            fi.library = isLibrary(f);
            fi.entryPoint = entryPoints.contains(fi.entry);
            Set<String> apis = funcApis.get(fi.entry);
            if (apis != null) {
                Set<String> cats = new HashSet<>();
                for (String a : apis) {
                    String c = apiCategory(a);
                    if (c != null) {
                        fi.suspicious.add(a);
                        Integer w = WEIGHTS.get(c);
                        fi.score += (w == null ? 1 : w) + (cats.add(c) ? 1 : 0);
                    }
                }
            }
            infos.add(fi);
            infoByEntry.put(fi.entry, fi);
        }
        int externals = 0;
        FunctionIterator eit = fm.getExternalFunctions();
        while (eit.hasNext()) {
            eit.next();
            externals++;
        }
        result.put("function_count", total);
        result.put("thunk_count", thunks);
        result.put("external_function_count", externals);

        List<FInfo> chosen = new ArrayList<>(infos);
        if (chosen.size() > maxFunctions) {
            chosen.sort(BY_SCORE_THEN_SIZE);
            truncated.put("functions", chosen.size());
            chosen = new ArrayList<>(chosen.subList(0, maxFunctions));
        }
        chosen.sort(Comparator.comparing(fi -> fi.entry));
        List<Object> out = new ArrayList<>();
        for (FInfo fi : chosen) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("name", fi.name);
            m.put("address", hex(fi.entry));
            m.put("size", fi.size);
            m.put("calls", calls(fi));
            m.put("suspicious_apis", new ArrayList<Object>(fi.suspicious));
            if (fi.library) {
                m.put("library", true);
            }
            if (fi.entryPoint) {
                m.put("entry", true);
            }
            out.add(m);
        }
        result.put("functions", out);

        Map<String, Object> xrefs = new TreeMap<>();
        Map<String, Object> cats = new TreeMap<>();
        for (Map.Entry<String, Set<Address>> e : apiUsers.entrySet()) {
            String cat = apiCategory(e.getKey());
            if (cat == null) {
                continue;
            }
            List<Object> names = new ArrayList<>();
            for (Address a : e.getValue()) {
                if (names.size() >= 50) {
                    break;
                }
                FInfo fi = infoByEntry.get(a);
                names.add(fi != null ? fi.name : hex(a));
            }
            xrefs.put(e.getKey(), names);
            cats.put(e.getKey(), cat);
        }
        result.put("suspicious_api_xrefs", xrefs);
        result.put("suspicious_api_categories", cats);
    }

    private static final Comparator<FInfo> BY_SCORE_THEN_SIZE = (a, b) -> {
        int c = Integer.compare(b.score, a.score);
        if (c != 0) {
            return c;
        }
        c = Long.compare(b.size, a.size);
        if (c != 0) {
            return c;
        }
        return a.entry.compareTo(b.entry);
    };

    private static final Comparator<FInfo> BY_SIZE = (a, b) -> {
        int c = Long.compare(b.size, a.size);
        return c != 0 ? c : a.entry.compareTo(b.entry);
    };

    private List<Object> calls(FInfo fi) {
        Set<String> names = new LinkedHashSet<>();
        Set<String> apis = funcApis.get(fi.entry);
        if (apis != null) {
            names.addAll(apis);
        }
        Set<String> internal = new TreeSet<>();
        try {
            for (Function c : fi.f.getCalledFunctions(monitor)) {
                Function target = c;
                if (c.isThunk()) {
                    Function t = c.getThunkedFunction(true);
                    if (t != null) {
                        target = t;
                    }
                }
                internal.add(target.getName());
            }
        }
        catch (Exception e) {
            // ignore - partial call list
        }
        names.addAll(internal);
        List<Object> out = new ArrayList<>();
        for (String n : names) {
            if (out.size() >= maxCalls) {
                break;
            }
            out.add(n);
        }
        return out;
    }

    private boolean isLibrary(Function f) {
        String n = f.getName();
        if (n.startsWith("FUN_") || MAIN_NAMES.contains(n)) {
            return false;
        }
        String ln = n.toLowerCase(Locale.ROOT);
        if (n.startsWith("_") || LIBRARY_EXACT.contains(ln)) {
            return true;
        }
        for (String t : LIBRARY_TOKENS) {
            if (ln.contains(t)) {
                return true;
            }
        }
        if (f.getParentNamespace() != null && !f.getParentNamespace().isGlobal()) {
            String ns = f.getParentNamespace().getName().toLowerCase(Locale.ROOT);
            if (ns.equals("std") || ns.startsWith("__") || ns.contains("crt") || ns.equals("concurrency")) {
                return true;
            }
        }
        Symbol s = f.getSymbol();
        // names applied by analyzers (Function ID library matches) rather than imported/user names
        return s != null && s.getSource() == SourceType.ANALYSIS && !entryPoints.contains(f.getEntryPoint());
    }

    // ================================================================== strings
    private void exportStrings() {
        List<Object> out = new ArrayList<>();
        List<Object> apiStrings = new ArrayList<>();
        DataIterator it = listing.getDefinedData(true);
        int visited = 0;
        boolean full = false;
        while (it.hasNext()) {
            if ((++visited & 0x3ff) == 0 && timeUp()) {
                warn("deadline reached while exporting strings");
                truncated.put("strings_with_xrefs", true);
                break;
            }
            Data d = it.next();
            if (!d.hasStringValue()) {
                continue;
            }
            Object v = d.getValue();
            if (!(v instanceof String)) {
                continue;
            }
            String s = (String) v;
            if (s.trim().length() < 4) {
                continue;
            }
            Set<String> fnames = new LinkedHashSet<>();
            int refCount = collectStringRefs(d, fnames);
            if (refCount == 0) {
                continue;
            }
            if (out.size() >= maxStrings) {
                full = true;
                break;
            }
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("value", s.length() > 1000 ? s.substring(0, 1000) : s);
            m.put("address", hex(d.getAddress()));
            m.put("type", stringType(d));
            m.put("functions", new ArrayList<Object>(fnames));
            m.put("ref_count", refCount);
            out.add(m);
            String trimmed = s.trim();
            if (apiStrings.size() < 200 && looksLikeApiName(trimmed)) {
                String cat = apiCategory(trimmed);
                if (cat != null) {
                    Map<String, Object> a = new LinkedHashMap<>();
                    a.put("api", trimmed);
                    a.put("category", cat);
                    a.put("address", hex(d.getAddress()));
                    a.put("functions", new ArrayList<Object>(fnames));
                    apiStrings.add(a);
                }
            }
        }
        if (full) {
            truncated.put("strings_with_xrefs", true);
        }
        result.put("strings_with_xrefs", out);
        result.put("api_name_strings", apiStrings);
    }

    private int collectStringRefs(Data d, Set<String> names) {
        int count = 0;
        ReferenceIterator refs = rm.getReferencesTo(d.getAddress());
        while (refs.hasNext() && count < 256) {
            Reference r = refs.next();
            count++;
            Address from = r.getFromAddress();
            if (from == null || !from.isMemoryAddress()) {
                continue;
            }
            Function f = fm.getFunctionContaining(from);
            if (f != null) {
                if (names.size() < 20) {
                    names.add(f.getName());
                }
                continue;
            }
            // string pointer stored in data: follow one level of indirection
            addReferencingFunctions(from, names);
            Data container = listing.getDataContaining(from);
            if (container != null && !container.getAddress().equals(from)) {
                addReferencingFunctions(container.getAddress(), names);
            }
        }
        return count;
    }

    private void addReferencingFunctions(Address target, Set<String> names) {
        ReferenceIterator refs = rm.getReferencesTo(target);
        int k = 0;
        while (refs.hasNext() && k++ < 32 && names.size() < 20) {
            Address from = refs.next().getFromAddress();
            if (from != null && from.isMemoryAddress()) {
                Function g = fm.getFunctionContaining(from);
                if (g != null) {
                    names.add(g.getName());
                }
            }
        }
    }

    private static String stringType(Data d) {
        String n = d.getDataType() != null ? d.getDataType().getName().toLowerCase(Locale.ROOT) : "";
        if (n.contains("unicode32") || n.contains("utf32")) {
            return "utf32";
        }
        if (n.contains("unicode") || n.contains("utf16") || n.contains("wchar")) {
            return "unicode";
        }
        if (n.contains("utf8") || n.contains("utf-8")) {
            return "utf8";
        }
        return "ascii";
    }

    private static boolean looksLikeApiName(String s) {
        if (s.length() < 7 || s.length() > 64 || !s.matches("[A-Za-z_][A-Za-z0-9_]*")) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            if (Character.isUpperCase(s.charAt(i))) {
                return true;
            }
        }
        return false;
    }

    // ============================================================ decompilation
    private List<FInfo> pickDecompileCandidates() {
        LinkedHashMap<Address, FInfo> picks = new LinkedHashMap<>();
        Map<Address, String> reasons = new HashMap<>();
        // 1. program entry / main-like functions (at most 3)
        int mains = 0;
        for (FInfo fi : infos) {
            if (mains >= 3) {
                break;
            }
            if (MAIN_NAMES.contains(fi.name) || (fi.entryPoint && fi.name.equals("entry"))) {
                picks.put(fi.entry, fi);
                reasons.put(fi.entry, "entry point / main function");
                mains++;
            }
        }
        // 2. functions referencing suspicious APIs
        List<FInfo> susp = new ArrayList<>();
        for (FInfo fi : infos) {
            if (!fi.library && fi.score > 0) {
                susp.add(fi);
            }
        }
        susp.sort(BY_SCORE_THEN_SIZE);
        for (FInfo fi : susp) {
            if (!picks.containsKey(fi.entry)) {
                picks.put(fi.entry, fi);
                reasons.put(fi.entry, "calls suspicious APIs: " + join(fi.suspicious, 6));
            }
        }
        // 3. other entry points (exports)
        for (FInfo fi : infos) {
            if (fi.entryPoint && !fi.library && !picks.containsKey(fi.entry)) {
                picks.put(fi.entry, fi);
                reasons.put(fi.entry, "exported / entry point function");
            }
        }
        // 4. largest non-library functions (compiler runtime code last)
        List<FInfo> big = new ArrayList<>();
        List<FInfo> runtime = new ArrayList<>();
        for (FInfo fi : infos) {
            if (!fi.library) {
                big.add(fi);
            }
        }
        big.sort(BY_SIZE);
        int limit = Math.max(maxDecompile * 2, maxDecompile + 10);
        for (FInfo fi : big) {
            if (picks.size() >= limit) {
                break;
            }
            if (picks.containsKey(fi.entry)) {
                continue;
            }
            if (runtimeLike(fi)) {
                runtime.add(fi);
                continue;
            }
            picks.put(fi.entry, fi);
            reasons.put(fi.entry, "large function (" + fi.size + " bytes)");
        }
        for (FInfo fi : runtime) {
            if (picks.size() >= limit) {
                break;
            }
            picks.put(fi.entry, fi);
            reasons.put(fi.entry, "large function (" + fi.size + " bytes, compiler runtime code)");
        }
        decompileReasons = reasons;
        return new ArrayList<>(picks.values());
    }

    /** True if the function uses constants that only occur in MSVC runtime (CRT) code. */
    private boolean runtimeLike(FInfo fi) {
        if (fi.runtime != null) {
            return fi.runtime;
        }
        boolean found = false;
        try {
            InstructionIterator it = listing.getInstructions(fi.f.getBody(), true);
            int k = 0;
            while (!found && it.hasNext() && k++ < 5000) {
                Instruction ins = it.next();
                for (int op = 0; !found && op < ins.getNumOperands(); op++) {
                    for (Object o : ins.getOpObjects(op)) {
                        if (o instanceof Scalar) {
                            Scalar s = (Scalar) o;
                            long v = s.getValue();
                            if (RUNTIME_CONSTANTS.contains(s.getUnsignedValue()) || RUNTIME_CONSTANTS.contains(v) ||
                                RUNTIME_CONSTANTS.contains(v & 0xffffffffL)) {
                                found = true;
                                break;
                            }
                        }
                    }
                }
            }
        }
        catch (Exception e) {
            found = false;
        }
        fi.runtime = found;
        return found;
    }

    private Map<Address, String> decompileReasons = new HashMap<>();

    private List<FInfo> exportDecompiled() throws Exception {
        List<FInfo> done = new ArrayList<>();
        List<Object> out = new ArrayList<>();
        result.put("decompiled", out);
        if (maxDecompile <= 0) {
            return done;
        }
        List<FInfo> picks = pickDecompileCandidates();
        decompDir.mkdirs();
        List<Object> failures = new ArrayList<>();
        DecompInterface ifc = new DecompInterface();
        try {
            ifc.setOptions(new DecompileOptions());
            ifc.toggleCCode(true);
            ifc.toggleSyntaxTree(false);
            ifc.setSimplificationStyle("decompile");
            if (!ifc.openProgram(currentProgram)) {
                warn("decompiler could not be started: " + ifc.getLastMessage());
                return done;
            }
            for (FInfo fi : picks) {
                if (out.size() >= maxDecompile) {
                    break;
                }
                if (timeUp()) {
                    warn("deadline reached during decompilation (" + out.size() + " functions decompiled)");
                    break;
                }
                DecompileResults res = ifc.decompileFunction(fi.f, decompileTimeout, monitor);
                String code = null;
                if (res != null && res.decompileCompleted()) {
                    DecompiledFunction df = res.getDecompiledFunction();
                    if (df != null) {
                        code = df.getC();
                    }
                }
                if (code == null || code.trim().isEmpty()) {
                    if (failures.size() < 50) {
                        failures.add(fi.name + ": " + (res != null ? res.getErrorMessage() : "no result"));
                    }
                    continue;
                }
                String reason = decompileReasons.getOrDefault(fi.entry, "");
                String fileName = safeFileName(fi.name) + "_" + Long.toHexString(fi.entry.getOffset()) + ".c";
                String header = "// Function: " + fi.name + "\n// Address:  " + hex(fi.entry) +
                    "\n// Size:     " + fi.size + " bytes\n// Reason:   " + reason +
                    "\n// Decompiled by Ghidra " + ghidraVersion + " (ADAPT export)\n\n";
                Files.write(new File(decompDir, fileName).toPath(),
                    (header + code).getBytes(StandardCharsets.UTF_8));
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("function", fi.name);
                m.put("address", hex(fi.entry));
                m.put("path", "decompiled/" + fileName);
                m.put("reason", reason);
                m.put("size", fi.size);
                m.put("lines", code.split("\n", -1).length);
                out.add(m);
                done.add(fi);
                if (out.size() % 5 == 0) {
                    writeJson();
                }
            }
        }
        finally {
            ifc.dispose();
        }
        if (!failures.isEmpty()) {
            result.put("decompile_failures", failures);
        }
        return done;
    }

    // ============================================================ byte patterns
    private void exportPatterns(List<FInfo> decompiled) {
        List<Object> out = new ArrayList<>();
        result.put("byte_patterns", out);
        if (maxPatterns <= 0) {
            return;
        }
        LinkedHashMap<Address, FInfo> cands = new LinkedHashMap<>();
        List<FInfo> susp = new ArrayList<>();
        for (FInfo fi : infos) {
            if (!fi.library && fi.score > 0) {
                susp.add(fi);
            }
        }
        susp.sort(BY_SCORE_THEN_SIZE);
        for (FInfo fi : susp) {
            cands.putIfAbsent(fi.entry, fi);
        }
        for (FInfo fi : decompiled) {
            cands.putIfAbsent(fi.entry, fi);
        }
        List<FInfo> big = new ArrayList<>(infos);
        big.sort(BY_SIZE);
        for (FInfo fi : big) {
            cands.putIfAbsent(fi.entry, fi);
        }
        // compiler runtime (CRT) code is identical in many binaries: use it only as a last resort
        List<FInfo> ordered = new ArrayList<>();
        List<FInfo> runtimeCands = new ArrayList<>();
        for (FInfo fi : cands.values()) {
            if (fi.library || fi.size < 16) {
                continue;
            }
            if (fi.suspicious.isEmpty() && runtimeLike(fi)) {
                runtimeCands.add(fi);
            }
            else {
                ordered.add(fi);
            }
            if (ordered.size() >= MAX_PATTERN_ATTEMPTS) {
                break;
            }
        }
        ordered.addAll(runtimeCands);
        Set<Address> decompiledSet = new HashSet<>();
        for (FInfo fi : decompiled) {
            decompiledSet.add(fi.entry);
        }
        Set<String> seen = new HashSet<>();
        int attempts = 0;
        int rejected = 0;
        for (FInfo fi : ordered) {
            if (out.size() >= maxPatterns || attempts >= MAX_PATTERN_ATTEMPTS) {
                break;
            }
            if (timeUp()) {
                warn("deadline reached during byte pattern extraction");
                break;
            }
            attempts++;
            String what;
            if (!fi.suspicious.isEmpty()) {
                what = fi.name + " (calls " + join(fi.suspicious, 4) + ")";
            }
            else if (decompiledSet.contains(fi.entry)) {
                what = fi.name + " (decompiled function)";
            }
            else if (Boolean.TRUE.equals(fi.runtime)) {
                what = fi.name + " (compiler runtime code, " + fi.size + " bytes)";
            }
            else {
                what = fi.name + " (large function, " + fi.size + " bytes)";
            }
            Map<String, Object> p = null;
            try {
                // 1) function body right after the compiler prologue (most distinctive),
                // 2) function start incl. prologue, 3) code leading up to a suspicious API call
                Instruction first = firstBodyInstruction(fi);
                Address bodyStart = first != null ? first.getAddress() : null;
                if (bodyStart != null) {
                    p = makePattern(fi, bodyStart, bodyStart, bodyStart.equals(fi.entry)
                        ? "start of " + what : "code after the prologue of " + what);
                }
                if (p == null && (bodyStart == null || !bodyStart.equals(fi.entry))) {
                    p = makePattern(fi, fi.entry, bodyStart, "start of " + what);
                }
                if (p == null && !fi.suspicious.isEmpty()) {
                    Object[] site = callSiteWindow(fi);
                    if (site != null) {
                        p = makePattern(fi, (Address) site[0], null,
                            "code before the call to " + site[1] + " in " + fi.name);
                    }
                }
            }
            catch (Exception e) {
                p = null;
            }
            if (p == null) {
                rejected++;
                continue;
            }
            if (!seen.add((String) p.get("pattern"))) {
                rejected++;
                continue;
            }
            out.add(p);
        }
        result.put("byte_pattern_attempts", attempts);
        result.put("byte_pattern_rejected", rejected);
    }

    private Object[] callSiteWindow(FInfo fi) {
        AddressSetView body = fi.f.getBody();
        InstructionIterator it = listing.getInstructions(body, true);
        while (it.hasNext()) {
            Instruction ins = it.next();
            if (!ins.getFlowType().isCall()) {
                continue;
            }
            String api = null;
            for (Reference r : ins.getReferencesFrom()) {
                String a = apiAddresses.get(r.getToAddress());
                if (a != null && apiCategory(a) != null) {
                    api = a;
                    break;
                }
            }
            if (api == null) {
                continue;
            }
            Instruction cur = ins;
            int total = ins.getLength();
            while (true) {
                Instruction prev = listing.getInstructionBefore(cur.getAddress());
                if (prev == null || !body.contains(prev.getAddress())) {
                    break;
                }
                Address after;
                try {
                    after = prev.getMaxAddress().addNoWrap(1);
                }
                catch (Exception e) {
                    break;
                }
                if (!after.equals(cur.getAddress()) || total + prev.getLength() > patternBytes) {
                    break;
                }
                total += prev.getLength();
                cur = prev;
            }
            return new Object[] { cur.getAddress(), api };
        }
        return null;
    }

    private Instruction nextInBody(Instruction ins, AddressSetView body) {
        Address next;
        try {
            next = ins.getMaxAddress().addNoWrap(1);
        }
        catch (Exception e) {
            return null;
        }
        if (!body.contains(next)) {
            return null;
        }
        return listing.getInstructionAt(next);
    }

    /**
     * Builds a YARA hex pattern from whole instructions starting at {@code from} (at most
     * pattern_bytes bytes). Instructions at or after {@code bodyStart} count as informative; when
     * bodyStart is null a stateless boiler-plate check is used instead.
     */
    private Map<String, Object> makePattern(FInfo fi, Address from, Address bodyStart, String reason) {
        AddressSetView body = fi.f.getBody();
        Instruction ins = listing.getInstructionAt(from);
        if (ins == null) {
            return null;
        }
        Address start = ins.getAddress();
        MemoryBlock block = mem.getBlock(start);
        if (block == null || !block.isInitialized()) {
            return null;
        }
        long fileOffset = fileOffset(start);
        if (fileOffset < 0) {
            return null;
        }
        int[] bytes = new int[patternBytes];
        boolean[] wild = new boolean[patternBytes];
        boolean[] info = new boolean[patternBytes];
        int n = 0;
        Address expected = start;
        while (ins != null && n < patternBytes) {
            if (!ins.getAddress().equals(expected) || !block.contains(ins.getMaxAddress())) {
                break;
            }
            byte[] b;
            try {
                b = ins.getBytes();
            }
            catch (Exception e) {
                break;
            }
            if (n + b.length > patternBytes) {
                break; // windows end on an instruction boundary
            }
            boolean[] w = operandWildcards(ins, b.length);
            boolean informative;
            if (bodyStart != null) {
                informative = ins.getAddress().compareTo(bodyStart) >= 0 &&
                    !isPadding(ins.getMnemonicString().toUpperCase(Locale.ROOT));
            }
            else {
                informative = !isPrologueLike(ins);
            }
            for (int i = 0; i < b.length; i++, n++) {
                bytes[n] = b[i] & 0xff;
                wild[n] = w[i];
                info[n] = informative;
            }
            try {
                expected = ins.getMaxAddress().addNoWrap(1);
            }
            catch (Exception e) {
                break;
            }
            ins = nextInBody(ins, body);
        }
        if (n < MIN_FIXED_BYTES) {
            return null;
        }
        // bytes changed by relocations (absolute addresses in relocatable images)
        try {
            Address end = start.addNoWrap(n - 1);
            Address relStart = start;
            try {
                relStart = start.subtractNoWrap(7);
            }
            catch (Exception e) {
                relStart = start;
            }
            RelocationTable rt = currentProgram.getRelocationTable();
            Iterator<Relocation> rit = rt.getRelocations(new AddressSet(relStart, end));
            while (rit.hasNext()) {
                Relocation r = rit.next();
                int len = r.getLength() > 0 ? r.getLength() : currentProgram.getDefaultPointerSize();
                long off = r.getAddress().subtract(start);
                for (int i = 0; i < len; i++) {
                    long k = off + i;
                    if (k >= 0 && k < n) {
                        wild[(int) k] = true;
                    }
                }
            }
        }
        catch (Exception e) {
            // no relocation info
        }
        // the window must map to contiguous file bytes
        try {
            if (fileOffset(start.addNoWrap(n - 1)) != fileOffset + n - 1) {
                return null;
            }
        }
        catch (Exception e) {
            return null;
        }
        int lo = 0;
        int hi = n - 1;
        while (lo <= hi && wild[lo]) {
            lo++;
        }
        while (hi >= lo && wild[hi]) {
            hi--;
        }
        if (hi < lo) {
            return null;
        }
        int len = hi - lo + 1;
        int fixed = 0;
        int wilds = 0;
        int informative = 0;
        int filler = 0;
        Set<Integer> distinct = new HashSet<>();
        for (int i = lo; i <= hi; i++) {
            if (wild[i]) {
                wilds++;
                continue;
            }
            fixed++;
            distinct.add(bytes[i]);
            if (info[i]) {
                informative++;
            }
            if (bytes[i] == 0x00 || bytes[i] == 0xCC || bytes[i] == 0x90 || bytes[i] == 0xFF) {
                filler++;
            }
        }
        if (fixed < MIN_FIXED_BYTES || wilds > MAX_WILDCARD_RATIO * len || distinct.size() < MIN_DISTINCT_BYTES ||
            filler * 2 > fixed) {
            return null;
        }
        if (x86 && informative < MIN_INFORMATIVE_BYTES) {
            return null; // generic prologue-only pattern
        }
        StringBuilder sb = new StringBuilder();
        for (int i = lo; i <= hi; i++) {
            if (sb.length() > 0) {
                sb.append(' ');
            }
            sb.append(wild[i] ? "??" : String.format("%02X", bytes[i]));
        }
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("function", fi.name);
        p.put("address", hex(start.add(lo)));
        p.put("function_address", hex(fi.entry));
        p.put("pattern", sb.toString());
        p.put("length", len);
        p.put("reason", reason);
        p.put("file_offset", fileOffset + lo);
        p.put("fixed_bytes", fixed);
        p.put("wildcards", wilds);
        return p;
    }

    private long fileOffset(Address a) {
        try {
            AddressSourceInfo info = mem.getAddressSourceInfo(a);
            return info == null ? -1 : info.getFileOffset();
        }
        catch (Exception e) {
            return -1;
        }
    }

    /** Marks the bytes of operands that encode (absolute or relative) addresses. */
    private boolean[] operandWildcards(Instruction ins, int len) {
        boolean[] w = new boolean[len];
        InstructionPrototype proto = ins.getPrototype();
        int ops = ins.getNumOperands();
        for (int op = 0; op < ops; op++) {
            boolean address;
            try {
                address = isAddressOperand(ins, op);
            }
            catch (Exception e) {
                address = false;
            }
            if (!address) {
                continue;
            }
            byte[] m = null;
            try {
                Mask mask = proto.getOperandValueMask(op);
                if (mask != null) {
                    m = mask.getBytes();
                }
            }
            catch (Exception e) {
                m = null;
            }
            boolean any = false;
            if (m != null) {
                int lim = Math.min(len, m.length);
                // x86 encodes displacements/immediates in whole bytes: wildcard the bytes fully owned by
                // the operand (ModR/M or SIB bytes that merely select registers stay fixed)
                for (int i = 0; i < lim; i++) {
                    if ((m[i] & 0xff) == 0xff) {
                        w[i] = true;
                        any = true;
                    }
                }
                if (!any && !x86) {
                    for (int i = 0; i < lim; i++) {
                        if (m[i] != 0) {
                            w[i] = true;
                            any = true;
                        }
                    }
                }
                any = true;
            }
            if (!any) {
                for (int i = 1; i < len; i++) {
                    w[i] = true;
                }
            }
        }
        return w;
    }

    /** True if the operand encodes an absolute or relative address (bytes that differ between builds). */
    private boolean isAddressOperand(Instruction ins, int op) {
        int t = ins.getOperandType(op);
        if (OperandType.isRelative(t)) {
            return true;
        }
        boolean baseRegister = false;
        for (Object o : ins.getOpObjects(op)) {
            if (o instanceof Register) {
                String rn = ((Register) o).getName().toUpperCase(Locale.ROOT);
                if (rn.equals("RIP") || rn.equals("EIP")) {
                    return true; // RIP-relative displacement
                }
                if (!(rn.length() == 2 && rn.endsWith("S"))) { // CS/DS/ES/FS/GS/SS are not base registers
                    baseRegister = true;
                }
            }
            else if (o instanceof Address) {
                Address a = (Address) o;
                if (a.isMemoryAddress() && mem.contains(a)) {
                    return true;
                }
            }
            else if (o instanceof Scalar) {
                long v = ((Scalar) o).getUnsignedValue();
                if (v >= 0x10000 && isProgramAddress(v)) {
                    return true;
                }
            }
        }
        if (baseRegister) {
            return false; // [reg + small displacement]: structure/stack offsets are kept
        }
        for (Reference r : ins.getOperandReferences(op)) {
            if (r.isStackReference() || r.isRegisterReference()) {
                continue;
            }
            if (r.isExternalReference()) {
                return true;
            }
            Address to = r.getToAddress();
            if (to != null && to.isMemoryAddress() && mem.contains(to)) {
                return true;
            }
        }
        return false;
    }

    private boolean hasRegister(Instruction ins, int op) {
        for (Object o : ins.getOpObjects(op)) {
            if (o instanceof Register) {
                return true;
            }
        }
        return false;
    }

    private boolean usesFrameRegister(Instruction ins, int op) {
        for (Object o : ins.getOpObjects(op)) {
            if (o instanceof Register && FRAME_REGS.contains(((Register) o).getName().toUpperCase(Locale.ROOT))) {
                return true;
            }
        }
        return false;
    }

    private boolean isProgramAddress(long v) {
        try {
            Address a = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(v);
            return mem.contains(a);
        }
        catch (Exception e) {
            return false;
        }
    }

    private static boolean isPadding(String m) {
        return m.equals("NOP") || m.equals("INT3") || m.startsWith("ENDBR");
    }

    private static boolean isVectorMove(String m) {
        return m.startsWith("MOVAP") || m.startsWith("MOVUP") || m.startsWith("MOVDQ") || m.startsWith("VMOVAP") ||
            m.startsWith("VMOVUP") || m.startsWith("VMOVDQ");
    }

    private static String regName(Register r) {
        return r != null ? r.getName().toUpperCase(Locale.ROOT) : "";
    }

    /** True if a memory operand is addressed through one of the given (frame) registers. */
    private boolean memUses(Instruction ins, int op, Set<String> regs) {
        for (Object o : ins.getOpObjects(op)) {
            if (o instanceof Register && regs.contains(((Register) o).getName().toUpperCase(Locale.ROOT))) {
                return true;
            }
        }
        return false;
    }

    private boolean isFsZero(Instruction ins, int op) {
        try {
            String rep = ins.getDefaultOperandRepresentation(op).toUpperCase(Locale.ROOT).replace(" ", "");
            return rep.contains("FS:[0X0]") || rep.contains("FS:[0]");
        }
        catch (Exception e) {
            return false;
        }
    }

    private boolean isImmediate(Instruction ins, int op) {
        Object[] objs = ins.getOpObjects(op);
        return objs.length == 1 && objs[0] instanceof Scalar && ins.getOperandReferences(op).length == 0;
    }

    /** Calls of compiler helpers that belong to a prologue (stack probe, SEH/EH frame setup). */
    private boolean isPrologueHelperCall(Instruction ins) {
        if (ins == null || !ins.getFlowType().isCall()) {
            return false;
        }
        for (Reference r : ins.getReferencesFrom()) {
            Symbol s = st.getPrimarySymbol(r.getToAddress());
            String name = s != null ? s.getName().toLowerCase(Locale.ROOT) : "";
            if (name.contains("chkstk") || name.contains("alloca_probe") || name.contains("seh_prolog") ||
                name.contains("eh_prolog")) {
                return true;
            }
        }
        return false;
    }

    private boolean referencesSecurityCookie(Instruction ins) {
        for (Reference r : ins.getReferencesFrom()) {
            Symbol s = st.getPrimarySymbol(r.getToAddress());
            if (s != null && s.getName().toLowerCase(Locale.ROOT).contains("security_cookie")) {
                return true;
            }
        }
        return false;
    }

    /** XOR reg, RSP/ESP/RBP/EBP - mixes the stack cookie with the frame address. */
    private boolean isCookieXor(Instruction ins, String reg, Set<String> frame) {
        if (ins == null || ins.getNumOperands() != 2 ||
            !ins.getMnemonicString().toUpperCase(Locale.ROOT).equals("XOR")) {
            return false;
        }
        String n0 = regName(ins.getRegister(0));
        String n1 = regName(ins.getRegister(1));
        return !n0.isEmpty() && (reg == null || n0.equals(reg)) && frame.contains(n1);
    }

    /**
     * Skips the compiler prologue (frame setup, register and XMM spills, stack probe, security
     * cookie, SEH registration) and returns the first instruction of the function body, or null.
     */
    private Instruction firstBodyInstruction(FInfo fi) {
        AddressSetView body = fi.f.getBody();
        Instruction ins = listing.getInstructionAt(fi.entry);
        if (!x86) {
            return ins;
        }
        Set<String> frame = new HashSet<>(FRAME_REGS);
        int skipped = 0;
        while (ins != null && skipped < 32) {
            int k = prologueStep(ins, body, frame);
            if (k <= 0) {
                return ins;
            }
            for (int i = 0; i < k && ins != null; i++) {
                ins = nextInBody(ins, body);
            }
            skipped += k;
        }
        return ins;
    }

    /** Number of instructions (0..3) starting at {@code ins} that are prologue boiler-plate. */
    private int prologueStep(Instruction ins, AddressSetView body, Set<String> frame) {
        Instruction next = nextInBody(ins, body);
        String m = ins.getMnemonicString().toUpperCase(Locale.ROOT);
        int ops = ins.getNumOperands();
        if (isPadding(m)) {
            return 1;
        }
        if (m.equals("PUSH") && ops == 1) {
            return 1; // callee-saved registers, or SEH frame constants (-2, scope table, handler)
        }
        if (isPrologueHelperCall(ins)) {
            return 1;
        }
        if (ops != 2) {
            return 0;
        }
        Register r0 = ins.getRegister(0);
        Register r1 = ins.getRegister(1);
        String n0 = regName(r0);
        String n1 = regName(r1);
        if (m.equals("MOV")) {
            if (r0 != null && r1 != null) { // MOV RBP,RSP / MOV RAX,RSP / argument moves
                if (frame.contains(n1)) {
                    frame.add(n0);
                }
                else if (!FRAME_REGS.contains(n0)) {
                    frame.remove(n0);
                }
                return 1;
            }
            if (r0 == null && r1 != null && (memUses(ins, 0, frame) || isFsZero(ins, 0))) {
                return 1; // register spill / cookie store / MOV FS:[0],reg
            }
            if (r0 != null && r1 == null) {
                if (isCookieXor(next, n0, frame)) {
                    if (!FRAME_REGS.contains(n0)) {
                        frame.remove(n0);
                    }
                    return 2; // MOV reg,[__security_cookie] ; XOR reg,RSP
                }
                if (referencesSecurityCookie(ins) || isFsZero(ins, 1)) {
                    if (!FRAME_REGS.contains(n0)) {
                        frame.remove(n0);
                    }
                    return 1;
                }
                if (isImmediate(ins, 1) && isPrologueHelperCall(next)) {
                    return 2; // MOV EAX,size ; CALL __chkstk
                }
                if (isImmediate(ins, 1) && (n0.equals("EAX") || n0.equals("RAX")) && next != null &&
                    next.getFlowType().isCall()) {
                    Instruction after = nextInBody(next, body);
                    if (after != null && after.getNumOperands() == 2 &&
                        after.getMnemonicString().toUpperCase(Locale.ROOT).equals("SUB") &&
                        STACK_REGS.contains(regName(after.getRegister(0))) &&
                        regName(after.getRegister(1)).endsWith("AX")) {
                        return 3; // MOV EAX,size ; CALL <stack probe> ; SUB RSP,RAX (unnamed __chkstk)
                    }
                }
            }
            return 0;
        }
        if (isVectorMove(m)) {
            return r0 == null && r1 != null && memUses(ins, 0, frame) ? 1 : 0; // XMM spill
        }
        if ((m.equals("SUB") || m.equals("ADD") || m.equals("AND")) && STACK_REGS.contains(n0)) {
            return 1;
        }
        if (m.equals("XOR")) {
            if (r0 != null && frame.contains(n1)) {
                return 1; // XOR reg,RSP (cookie)
            }
            if (r0 == null && r1 != null && memUses(ins, 0, frame)) {
                return 1; // XOR [EBP-8],EAX (SEH4 scope table cookie)
            }
            return 0;
        }
        if (m.equals("LEA")) {
            if (n0.equals("RBP") || n0.equals("EBP")) {
                return 1;
            }
            if (r0 != null && memUses(ins, 1, frame) && next != null && next.getNumOperands() == 2 &&
                next.getMnemonicString().toUpperCase(Locale.ROOT).equals("MOV") && isFsZero(next, 0)) {
                return 2; // LEA EAX,[EBP-x] ; MOV FS:[0],EAX
            }
        }
        return 0;
    }

    /** Stateless check for compiler boiler-plate (used for windows not starting at a function entry). */
    private boolean isPrologueLike(Instruction ins) {
        if (!x86) {
            return false;
        }
        String m = ins.getMnemonicString().toUpperCase(Locale.ROOT);
        int ops = ins.getNumOperands();
        if (isPadding(m)) {
            return true;
        }
        if ((m.equals("PUSH") || m.equals("POP")) && ops == 1 && ins.getRegister(0) != null) {
            return true;
        }
        if (isPrologueHelperCall(ins) || referencesSecurityCookie(ins)) {
            return true;
        }
        if (ops == 2) {
            Register r0 = ins.getRegister(0);
            Register r1 = ins.getRegister(1);
            String n0 = regName(r0);
            String n1 = regName(r1);
            if (m.equals("MOV") && r0 != null && r1 != null) {
                return true;
            }
            if ((m.equals("SUB") || m.equals("ADD") || m.equals("AND")) && STACK_REGS.contains(n0)) {
                return true;
            }
            if (m.equals("XOR") && FRAME_REGS.contains(n1)) {
                return true;
            }
            if (m.equals("LEA") && (n0.equals("RBP") || n0.equals("EBP"))) {
                return true;
            }
            if ((m.equals("MOV") || isVectorMove(m)) && r0 == null && r1 != null && usesFrameRegister(ins, 0)) {
                return true;
            }
        }
        return false;
    }

    // ================================================================== helpers
    static String normalizeApi(String raw) {
        if (raw == null) {
            return "";
        }
        String n = raw.trim();
        int i = n.lastIndexOf("::");
        if (i >= 0) {
            n = n.substring(i + 2);
        }
        i = n.lastIndexOf('!');
        if (i >= 0) {
            n = n.substring(i + 1);
        }
        if (n.startsWith("__imp_")) {
            n = n.substring(6);
        }
        while (n.length() > 1 && n.charAt(0) == '_') {
            n = n.substring(1);
        }
        i = n.indexOf('@');
        if (i > 0) {
            n = n.substring(0, i);
        }
        return n;
    }

    static String apiCategory(String raw) {
        String n = normalizeApi(raw);
        if (n.isEmpty()) {
            return null;
        }
        String c = SUSPICIOUS.get(n.toLowerCase(Locale.ROOT));
        if (c == null && n.length() > 3) {
            char last = n.charAt(n.length() - 1);
            if (last == 'A' || last == 'W') {
                c = SUSPICIOUS.get(n.substring(0, n.length() - 1).toLowerCase(Locale.ROOT));
            }
        }
        return c;
    }

    private static String join(Collection<String> items, int max) {
        StringBuilder sb = new StringBuilder();
        int i = 0;
        for (String s : items) {
            if (i == max) {
                sb.append(", ...");
                break;
            }
            if (i > 0) {
                sb.append(", ");
            }
            sb.append(s);
            i++;
        }
        return sb.toString();
    }

    private static String safeFileName(String name) {
        String s = name.replaceAll("[^A-Za-z0-9_.-]", "_");
        while (s.startsWith(".")) {
            s = s.substring(1);
        }
        if (s.isEmpty()) {
            s = "function";
        }
        return s.length() > 60 ? s.substring(0, 60) : s;
    }

    private static String hex(Address a) {
        return a == null ? "" : "0x" + Long.toHexString(a.getOffset());
    }

    // ===================================================================== JSON
    private void writeJson() {
        try {
            timings.put("total_ms", System.currentTimeMillis() - startMs);
            StringBuilder sb = new StringBuilder(1 << 16);
            toJson(sb, result);
            File tmp = new File(outFile.getPath() + ".tmp");
            Files.write(tmp.toPath(), sb.toString().getBytes(StandardCharsets.US_ASCII));
            try {
                Files.move(tmp.toPath(), outFile.toPath(), StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE);
            }
            catch (Exception e) {
                Files.move(tmp.toPath(), outFile.toPath(), StandardCopyOption.REPLACE_EXISTING);
            }
        }
        catch (Exception e) {
            printerr("ADAPTExport: cannot write " + outFile + ": " + e);
        }
    }

    private static void toJson(StringBuilder sb, Object o) {
        if (o == null) {
            sb.append("null");
        }
        else if (o instanceof String) {
            appendString(sb, (String) o);
        }
        else if (o instanceof Boolean) {
            sb.append(((Boolean) o).booleanValue() ? "true" : "false");
        }
        else if (o instanceof Double || o instanceof Float) {
            double d = ((Number) o).doubleValue();
            sb.append(Double.isNaN(d) || Double.isInfinite(d) ? "null" : Double.toString(d));
        }
        else if (o instanceof Number) {
            sb.append(Long.toString(((Number) o).longValue()));
        }
        else if (o instanceof Map) {
            sb.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> e : ((Map<?, ?>) o).entrySet()) {
                if (!first) {
                    sb.append(',');
                }
                first = false;
                appendString(sb, String.valueOf(e.getKey()));
                sb.append(':');
                toJson(sb, e.getValue());
            }
            sb.append('}');
        }
        else if (o instanceof Collection) {
            sb.append('[');
            boolean first = true;
            for (Object v : (Collection<?>) o) {
                if (!first) {
                    sb.append(',');
                }
                first = false;
                toJson(sb, v);
            }
            sb.append(']');
        }
        else {
            appendString(sb, o.toString());
        }
    }

    private static final char[] HEX = "0123456789abcdef".toCharArray();

    private static void appendUnicode(StringBuilder sb, char c) {
        sb.append("\\u").append(HEX[(c >> 12) & 0xf]).append(HEX[(c >> 8) & 0xf]).append(HEX[(c >> 4) & 0xf])
                .append(HEX[c & 0xf]);
    }

    /** JSON string with all non-ASCII characters escaped; lone surrogates become U+FFFD. */
    private static void appendString(StringBuilder sb, String s) {
        sb.append('"');
        int len = s.length();
        for (int i = 0; i < len; i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"':
                    sb.append("\\\"");
                    break;
                case '\\':
                    sb.append("\\\\");
                    break;
                case '\n':
                    sb.append("\\n");
                    break;
                case '\r':
                    sb.append("\\r");
                    break;
                case '\t':
                    sb.append("\\t");
                    break;
                default:
                    if (Character.isHighSurrogate(c)) {
                        if (i + 1 < len && Character.isLowSurrogate(s.charAt(i + 1))) {
                            appendUnicode(sb, c);
                            appendUnicode(sb, s.charAt(i + 1));
                            i++;
                        }
                        else {
                            appendUnicode(sb, '\ufffd');
                        }
                    }
                    else if (Character.isLowSurrogate(c)) {
                        appendUnicode(sb, '\ufffd');
                    }
                    else if (c < 0x20 || c > 0x7e) {
                        appendUnicode(sb, c);
                    }
                    else {
                        sb.append(c);
                    }
            }
        }
        sb.append('"');
    }
}
