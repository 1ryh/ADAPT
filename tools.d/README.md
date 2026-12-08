# External tool definitions (tools.d)

Wrap any command-line analysis tool without writing Python. Each `*.json` (or
`*.yaml` / `*.yml`) file describes one tool, a list of tools, or
`{"tools": [...]}`. The `external_tools` static analyzer runs every enabled
tool that it can find, stores the parsed output under
`report.static["external_tools"][<name>]`, and saves the raw output as
`artifacts\tools\<name>.txt`.

```json
{
  "name": "die",
  "title": "Detect It Easy",
  "executable": "diec.exe",
  "search": ["C:\\Tools\\die\\diec.exe", "%ProgramFiles%\\DIE\\diec.exe"],
  "args": ["-j", "{sample}"],
  "timeout": 120,
  "applies_to": ["pe_exe", "pe_dll"],
  "output": "json",
  "enabled": true
}
```

* Placeholders (in `args` and `env`): `{sample}` (sample path), `{out_dir}`
  (per-tool artifact folder and working directory), `{name}` (sample file
  name), `{sha256}`, `{md5}`, `{sha1}`, `{category}`, `{tool}`.
* `output` is `json`, `text` or `lines`.
* `applies_to` takes sample categories such as `pe_exe`, `pe_dll`,
  `powershell` or `script`. It also takes globs (`pe_*`), families (`pe`,
  `script`, `office`), extensions (`.docm`), or `all` / `any`. An empty list
  matches every sample.
* Optional fields are `description`, `encoding` (the output code page, default
  `utf-8`) and `env` (extra environment variables).
* `.py`, `.ps1` and `.jar` executables are started through Python, PowerShell
  and Java respectively.
* To override the executable location, run
  `adapt-cli.exe config --set tools.<name>=C:\path\tool.exe`.

ADAPT ships definitions for DIE, Sigcheck, ExifTool, TrID and Manalyze in
`_internal\adapt\resources\tools.d`. Put a file with the same `name` here to
override one of them. Definitions can also live in `%APPDATA%\ADAPT\tools.d`.
Tools that are not installed are simply listed as *missing*.
See `docs\PLUGIN_DEVELOPMENT.md` section 6 for every field.
