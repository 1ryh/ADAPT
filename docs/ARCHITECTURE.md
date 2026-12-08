# ADAPT architecture

This document explains how ADAPT is put together. It is meant for anyone who
maintains the core or adds larger features. Plugin authors only need
[PLUGIN_DEVELOPMENT.md](PLUGIN_DEVELOPMENT.md).

## 1. Design goals

| Goal | How it is achieved |
|---|---|
| Easy to extend | Every analysis step is a plugin, discovered automatically. Signatures, YARA rules, tool wrappers and configuration are data files in drop-in folders next to the exe. |
| Robust | One failing plugin never aborts an analysis. Errors go to `report.errors` and `report.plugin_status`. Missing tools or missing admin rights make plugins *unavailable*; they do not crash anything. |
| Reproducible output | `report.json` holds everything. Rules and reports can be regenerated from it later (`adapt-cli rules`, `adapt-cli report`) without running the sample again. |
| Safe by default | Dynamic analysis is refused on a physical host unless the analyst explicitly confirms. Samples always run from a staging copy, and the whole process tree is killed at the end. |
| Two front-ends, one engine | The GUI (`ADAPT.exe`) and the CLI (`adapt-cli.exe`) both drive the same `AnalysisPipeline`. |

## 2. Package layout

```
adapt/
├── core/                   engine (no plugin-specific knowledge)
│   ├── pipeline.py         AnalysisPipeline: phases, dynamic run loop, rules, reports
│   ├── plugin.py           plugin base classes + PluginOption
│   ├── registry.py         PluginManager: discovery of built-in + drop-in plugins
│   ├── context.py          AnalysisContext / AnalysisOptions / ExecutionInfo
│   ├── models.py           AnalysisReport and normalised data classes
│   ├── executor.py         launches samples (exe, dll, scripts, documents, ...)
│   ├── process_tracker.py  follows the sample's process tree (job object + polling + adoption)
│   ├── _jobobject.py       Windows job object / process handle helpers (ctypes)
│   ├── environment.py      admin / VM / Sysmon / OS detection
│   ├── tools.py            ToolLocator (Ghidra, Java, tshark, Sysmon, capa, ...)
│   ├── filetypes.py        magic-based file type identification
│   ├── iocs.py             IOC extraction helpers (URLs, IPs, domains, paths, keys)
│   ├── whitelist.py        noise / benign-infrastructure filtering
│   ├── config.py           layered YAML configuration
│   ├── paths.py            source vs frozen paths, extension folders
│   ├── events.py           EventBus (progress/log), CancelToken
│   ├── logsetup.py, utils.py
├── plugins/
│   ├── static/             hashes, fileinfo, pe, strings, script, ghidra, yara_scan, capa, floss, external_tools
│   ├── dynamic/            api_trace, network, filesystem, registry, system_state, eventlogs,
│   │                       enhanced_logging, handles, memory, screenshots
│   ├── post/               correlate, commands, dropped_files, ioc_aggregator, timeline, scoring
│   ├── signatures/         yaml_signatures (engine), builtin_signatures (code signatures)
│   ├── rules/              yara_rules, sigma_rules, snort_rules
│   └── reports/            json_report, html_report, csv_iocs (+ STIX 2.1)
├── gui/                    PySide6 front-end (main window, worker thread, settings, report view)
├── resources/              default_config.yaml, signatures, yara_rules, tools.d, templates,
│                           ghidra_scripts, frida agent, sysmon config, icons
├── cli.py                  command line interface
├── main_gui.py / main_cli.py   PyInstaller entry points
```

## 3. Analysis flow

```mermaid
flowchart TD
    A["Sample(s) selected in GUI / CLI"] --> B["AnalysisPipeline.analyze_batch"]
    B --> C["identify file type, hash, create output folder"]
    C --> S["STATIC plugins (ordered)"]
    S --> D{"dynamic enabled and allowed?"}
    D -- "no" --> P
    D -- "yes" --> E["stage copy in %TEMP%\\ADAPT_Staging"]
    E --> F["monitors start()"]
    F --> G["launch: api_trace (Frida) or executor"]
    G --> H["tick() loop until timeout / tree exited / cancel"]
    H --> I["before_terminate() - memory, handles"]
    I --> J["kill process tree, settle"]
    J --> K["stop() then collect()"]
    K --> P["POST plugins (order < 500)"]
    P --> Q["SIGNATURES (YAML + code)"]
    Q --> R["POST plugins (order >= 500) - scoring"]
    R --> T["RULE generators - YARA, Sigma, Snort 2/3"]
    T --> U["REPORT plugins - JSON, HTML, CSV, STIX"]
    U --> V["batch: combined rules + batch summary"]
```

### Dynamic phase in detail

```mermaid
sequenceDiagram
    participant P as Pipeline
    participant M as Monitors
    participant L as Launcher (api_trace / executor)
    participant T as ProcessTracker
    P->>M: start(ctx) in order (network, filesystem, registry, ...)
    P->>P: optional baseline window (noise learning)
    P->>L: launch(argv, cwd) - created suspended
    L->>T: attach(pid) - job object, then resume
    L-->>P: root PID
    P->>T: track(root PID)
    P->>M: on_launched(pid)
    loop every second until timeout / all exited / cancelled
        P->>T: poll children (job notifications arrive continuously)
        P->>M: tick(elapsed)
    end
    P->>M: before_terminate()
    P->>T: kill tree
    P->>M: stop() in reverse order
    P->>M: collect() - publish to ctx.report
```

Key points:

* **Process attribution.** `ProcessTracker` combines two sources:
  * **Job object** (`dynamic.job_tracking`, on by default). The executor
    creates the sample suspended, `executor.launch(plan, on_created=...)`
    calls `ProcessTracker.attach(pid)`, which puts it into a private Windows
    job object (`core/_jobobject.py`), and only then resumes it. The Frida
    launcher does the same through `FridaTracer.start(..., on_spawned=...)`.
    Windows adds every descendant to the job and reports each creation and
    exit through an I/O completion port, so processes that live for a few
    milliseconds (`whoami.exe`, `curl.exe` started by a script) are recorded,
    normally with their command line and exit code. The tracker keeps a
    handle to each running member, so its PID cannot be reused and its exit
    code stays readable. `kill_all()` uses `TerminateJobObject` first. The job
    sets no limits, allows breakaway and does not kill on close.
    The command line is the one detail that disappears with the process (a
    script's children often live for 20-50 ms). The job's reader thread
    therefore runs at raised priority, drains the completion port in batches,
    and only opens each new member and reads its command line (ctypes calls
    that keep the GIL, well under a millisecond) before it queues the
    notification; a worker thread inspects the queued members in order. While
    the job is active the tracker also lowers the interpreter's switch
    interval below 1 ms (`dynamic.job_fast_switching`, on by default; restored
    by `stop()`), so the reader gets the GIL at once instead of waiting for
    the next 15.6 ms timer tick while monitor threads are busy. This costs CPU
    time only while several ADAPT threads compete for the GIL.
  * **Polling** of the process list (every `dynamic.process_poll_interval`
    seconds) records every new process, links children to tracked parents,
    and adopts processes started from files the sample dropped
    (`add_watch_path`) or spawned by `wmiprvse.exe` while the sample runs.
    It covers what the job cannot see: processes that broke away (UAC
    elevation, `CREATE_BREAKAWAY_FROM_JOB`) and processes started through WMI,
    the task scheduler, services or a spoofed parent.

  Each `ProcessInfo` lists the `sources` that saw it (`job`, `psutil`).
  `report.dynamic.process_tracker.job_tracking` holds `enabled, active,
  attached, seen, missed, missed_by_polling, error, notifications{}`;
  `missed_by_polling` counts the processes only the job saw. A sample can
  detect the job (`IsProcessInJob`); set `dynamic.job_tracking: false` to
  rely on polling only. Monitors use `ctx.tracker.is_tracked(pid)` to mark
  events as `attributed`. When Sysmon is available, its ProcessGuid events
  refine the tree.
* **Noise handling.** Monitors record everything they observe. The `correlate`
  post-processor then flags noise and whitelisted items using the `whitelist`
  config section and, when one was recorded, the baseline window. Flagged
  items stay in the report but are ignored by signatures and rule generators.
* **IOC attribution.** `ioc_aggregator` turns attributed events into
  high-confidence IOCs. Processes the sample wrote into or started threads in
  (`post/_common.injected_pids`, from the API trace) count as related at
  medium confidence. Network events of PIDs outside the tree are skipped and
  counted in `meta.ioc_aggregator.foreign_network_skipped`. Events without a
  PID stay as unattributed medium-confidence IOCs (network ones only while
  `include_unattributed_network` is on). `AnalysisReport.add_ioc()` never
  accepts the hash of an empty file.
* **Execution window.** `ctx.execution` records the monitor start, the launch,
  the end of the run window and the monitor end. `ctx.in_window(epoch)` lets
  log-based monitors (event logs, Sysmon) keep only relevant records.

### Frida API tracer

`api_trace` spawns the sample under Frida, loads `resources\frida\agent.js`
into it and follows child processes through child gating. The agent follows a
few rules so that traced processes, .NET ones such as powershell.exe in
particular, do not deadlock or hang:

* **No loader calls inside hooks.** Hook callbacks and the module observer
  hold Frida's JS lock. They never enumerate modules, look modules up or call
  `GetProcAddress` / `Module.findExportByName`. Otherwise a thread that holds
  the loader lock and enters a hook would wait for the JS lock forever. Module
  ranges live in a JS-side table that the module observer maintains. Exports
  are resolved by parsing the PE export directory in memory.
* **No hot hooks by default.** The CLR calls process-local `VirtualAlloc` /
  `VirtualProtect` thousands of times. Intercepting them made .NET processes
  slow or hang, even with empty callbacks, so they are hooked only when
  `plugins.api_trace.hook_self_vmem` is set. The remote variants used for
  injection are always hooked, and the memory monitor still reports
  executable memory.
* **Exit path.** Nothing that runs after `NtTerminateProcess` is hooked. On
  the entry of `RtlExitUserProcess` the agent sends its last batch and removes
  all of its hooks. If Frida's agent still keeps a process from finishing its
  exit (one thread left while the session is attached), `api_trace.tick()`
  kills the process after `plugins.api_trace.exit_hang_seconds` (3 s by
  default) and marks it with `exit_hang` in the report.
* **Frida helper process.** Frida runs a helper (`idund.exe` in
  `%TEMP%\frida-<version>-<hash>\`) as a child of ADAPT. Left alone, it lingers
  for about 30 s after ADAPT exits and holds the inherited console pipe open.
  `register_daemon_reaper()` in `_frida_tracer.py` registers an `atexit` hook
  that calls `frida.shutdown()` and then terminates only ADAPT's own `idund`
  children (`plugins.api_trace.stop_frida_daemon`). Python 3.12 and later do
  not allow new threads during interpreter shutdown, so the thread that runs
  `frida.shutdown()` with a timeout is started when the hook is registered.
  In the report, `idund.exe` and ADAPT's other helpers (packet capture,
  `auditpol`, ...) are listed under `process_tracker.adapt_helper_processes`,
  not among the other processes started during the run. A process counts as a
  helper only if ADAPT is its parent and its image is a known helper
  (`pipeline.is_adapt_helper`).

## 4. Data model

`AnalysisReport` (`core/models.py`) is the single source of truth:

* **Raw plugin output** goes in `report.static[<plugin>]` and
  `report.dynamic[<plugin>]`. These are free-form, JSON-serialisable dicts.
* **Normalised collections** are `processes`, `commands`, `registry`,
  `files`, `network` (dns/http/tls/connections), `iocs`, `findings`,
  `rules`, `artifacts` and `timeline`. Always fill them through
  `report.add_*()`, which de-duplicates, merges sources and is thread-safe.
* **Outcome fields** are `score` (0–100), `verdict`
  (clean/suspicious/malicious/unknown), `plugin_status`, `errors` and
  `warnings`.

Because rule generators and reporters depend only on the normalised
collections, a new data source (for example an ETW-based monitor) feeds every
existing signature, rule generator and report automatically.

`report.json` carries `report_version` (`adapt.REPORT_FORMAT_VERSION`).
`AnalysisReport.load()` tolerates unknown or missing fields, so older reports
can still be re-processed.

## 5. Extension points and discovery order

| Extension | Locations, in load order (later entries override earlier ones by name/id) |
|---|---|
| Plugins | `adapt.plugins.*` (built-in) → `<exe dir>\plugins` → `%APPDATA%\ADAPT\plugins` → `general.extra_plugin_dirs` |
| YAML signatures | `resources\signatures` → `<exe dir>\signatures` → `%APPDATA%\ADAPT\signatures` |
| YARA scan rules | `resources\yara_rules` → `<exe dir>\yara_rules` → `%APPDATA%\ADAPT\yara_rules` |
| Tool definitions | `resources\tools.d` → `<exe dir>\tools.d` → `%APPDATA%\ADAPT\tools.d` |
| Configuration | `resources\default_config.yaml` ← `config.yaml` (next to the exe if that folder is writable, else `%APPDATA%\ADAPT`, or `ADAPT_CONFIG`) ← `--config` / `--set` / GUI |

Plugin discovery (`core/registry.py`) imports every module under
`adapt.plugins` and registers concrete subclasses of the plugin base classes.
In the frozen build, `pkgutil` results are merged with
`adapt/plugins/_index.py`, which `adapt.spec` generates at build time. An
external plugin with the same `name` replaces the built-in one, which allows
hot-fixes without rebuilding. Import errors are collected in
`PluginManager.load_errors`. They appear in `adapt-cli plugins` (exit code 1)
and in the GUI.

## 6. Threading model

* The CLI runs the pipeline on the main thread. Ctrl+C sets the `CancelToken`.
* The GUI runs the pipeline in a `QThread` worker. The pipeline's `EventBus`
  callbacks are re-emitted as Qt signals, so widgets are only touched on the
  GUI thread. *Stop* calls `CancelToken.cancel()`. Every long loop in the
  pipeline and the plugins checks `ctx.cancelled`.
* Inside an analysis, monitors may run their own background threads (capture
  readers, watchdog observers, Frida message handlers). They must stop them in
  `stop()`.

## 7. Safety model

1. `environment.detect_environment()` looks for virtual-machine artefacts:
   BIOS and system strings, VM tools and guest-driver registry keys, and NIC
   MAC prefixes.
2. On a physical host the pipeline refuses dynamic analysis unless
   `dynamic.allow_physical_host` is set, `--allow-host` is passed, or the GUI
   or CLI confirmation callback returns True.
3. The sample is copied to `%TEMP%\ADAPT_Staging\<analysis id>\` and executed
   from there. The original file is never executed.
4. After the timeout, the complete tracked process tree is terminated
   (`dynamic.kill_after`). Staging folders are removed afterwards
   (`dynamic.cleanup_staging`).
5. ADAPT never disables Defender, the firewall, AMSI or UAC, and never
   elevates silently. Features that need administrator rights (Sysmon and
   Security log access, pktmon, enhanced PowerShell/audit logging, full memory
   access) report themselves as *unavailable* when not elevated.
   `enhanced_logging` restores every setting it changed.

> ADAPT executes the samples you give it. Analyse real malware only inside a
> disposable, isolated virtual machine (host-only or simulated network,
> snapshot before every run).

## 8. Build and distribution

`build.ps1` runs PyInstaller with `adapt.spec`. It builds in `%TEMP%` to avoid
OneDrive locks and produces:

```
dist\ADAPT\
├── ADAPT.exe            windowed GUI
├── adapt-cli.exe        console interface
├── _internal\           Python runtime, libraries, adapt\resources (bundled defaults)
├── plugins\             drop-in plugins (+ example_plugin.py)
├── signatures\          drop-in YAML signatures
├── yara_rules\          drop-in YARA scan rules
├── tools.d\             drop-in tool definitions
├── docs\                documentation
├── tools\               make_test_samples.py (benign test samples)
├── config.example.yaml  every configuration key with its default
└── reports\             created on first run (default output folder)
```

Both executables share `_internal`. Bundled resources are located through
`paths.resource()`, which resolves to `sys._MEIPASS\adapt\resources` when
frozen and to `adapt\resources` when running from source.
