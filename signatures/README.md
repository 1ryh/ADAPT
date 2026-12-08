# Custom behaviour signatures

Every `*.yaml` / `*.yml` file in this folder is loaded together with the
built-in signature packs. No rebuild is needed. Signatures can also live in
`%APPDATA%\ADAPT\signatures`.

```yaml
signatures:
  - id: LOCAL-001                 # unique id; reusing a built-in id overrides it
    name: Sample writes a batch file to TEMP
    description: A .bat or .cmd file was created in a temporary folder.
    severity: 5                   # 1 (info) .. 10 (critical)
    category: execution
    mitre: [T1059.003]
    match: any                    # any | all
    conditions:
      - field: file.path
        regex: '\\(Temp|tmp)\\[^\\]+\.(bat|cmd)$'
        action: [created, modified]
```

Operators: `equals`, `contains`, `startswith`, `endswith`, `regex` (all
case-insensitive; a value or a list meaning "any of"). Optional condition
keys: `exclude:` (may test another attribute of the same event with
`field:`), `action:`, `min_count:`, `include_noise:`. Signature-level keys:
`match: any|all`, `min_count`, `include_noise`, `enabled`.

To switch off a built-in signature, add an entry with only its id:

```yaml
signatures:
  - id: ADAPT-DISC-001
    enabled: false
```

(or list the id in `plugins.yaml_signatures.disabled_ids`). Sub-folders are
scanned too, and a file may also hold a bare list or a single signature.

Fields include `process.image`, `process.command_line`, `command`,
`registry.key`, `registry.value_name`, `registry.data`, `registry.path`,
`file.path`, `network.domain`, `network.ip`, `network.port`, `network.url`,
`network.user_agent`, `network.ja3`, `ioc.<type>`, `mutex`, `pipe`, `string`,
`import`, `api`, and `yara`. The full reference is §5 of
`docs\PLUGIN_DEVELOPMENT.md`, and the header of every bundled pack
(`_internal\adapt\resources\signatures\*.yaml`) repeats the format.

To test your signatures against an existing analysis without running the
sample again:

```powershell
adapt-cli.exe report reports\<analysis folder> --signatures
```
