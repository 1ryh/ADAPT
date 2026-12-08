# Additional YARA rules

Every `*.yar` / `*.yara` file in this folder is compiled together with the
rules bundled with ADAPT. The `yara_scan` analyzer runs them against:

* the sample,
* dropped files,
* memory dumps (when memory dumping is enabled).

Matches appear in the report and in `report.static["yara_scan"]`. You can use
them in YAML signatures through the `yara` field.

* Community rule sets work here, for example signature-base or YARA-Forge
  packs. A file that fails to compile is skipped and reported; the other files
  still load.
* Rules can also live in `%APPDATA%\ADAPT\yara_rules`.
* The rules that ADAPT **generates** from an analysis are written to
  `<report folder>\rules\`, not to this folder. Copy them here if you want
  every future sample to be scanned with them.
