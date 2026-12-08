# Drop-in plugins

Every `.py` file (or package folder with an `__init__.py`) in this folder is
loaded when ADAPT starts. No rebuild of `ADAPT.exe` is needed.

* `example_plugin.py` contains two plugins, a post-processor and a code
  signature. Both are disabled by default. Copy the file to start your own.
* A plugin whose `name` matches a built-in plugin **replaces** it. Use this to
  hot-fix shipped behaviour.
* Put helper libraries in `plugins\lib\`. That folder is added to `sys.path`.
* Files whose names start with `_` or `.` are ignored.
* Plugins can also live in `%APPDATA%\ADAPT\plugins` (per user).

Check that your plugin loads (load errors are listed at the end):

```powershell
adapt-cli.exe plugins
adapt-cli.exe analyze C:\samples\test.exe --no-dynamic --enable my_plugin
```

Plugin categories: `StaticAnalyzer`, `DynamicMonitor`, `PostProcessor`,
`Signature`, `RuleGenerator`, `Reporter` (from `adapt.core.plugin`).
The complete API and data contract are in `docs\PLUGIN_DEVELOPMENT.md`.

> The frozen build includes the Python standard library and every library that
> ADAPT itself uses (pefile, yara, psutil, dpkt, frida, PySide6, jinja2, yaml,
> pywin32, ...). Other third-party packages must go in `plugins\lib\`.
