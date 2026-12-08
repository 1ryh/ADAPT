"""Command line interface (``adapt-cli.exe`` or ``python -m adapt``).

Examples::

    adapt-cli analyze sample.exe
    adapt-cli analyze sample.exe --vm          (dynamic phase in a disposable Windows Sandbox)
    adapt-cli analyze C:\\samples --recursive --timeout 120 --rules yara,sigma
    adapt-cli analyze dropper.ps1 --no-dynamic
    adapt-cli rules reports\\20250101_120000_sample.exe_1a2b3c4d\\report.json
    adapt-cli plugins
    adapt-cli tools
"""

from __future__ import annotations

import argparse
import glob
import json
import logging
import os
import sys
import time
from pathlib import Path
from typing import Optional

from adapt import APP_FULL_NAME, APP_NAME, __version__

RULE_TYPES = ("yara", "sigma", "snort")
EXEC_METHODS = ("auto", "direct", "shell", "rundll32", "regsvr32", "powershell", "wscript", "cscript", "cmd",
                "mshta", "msiexec", "python", "java")


# --------------------------------------------------------------------------
# parser
# --------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="adapt-cli",
        description=f"{APP_FULL_NAME} {__version__} - automated dynamic malware analysis with YARA, Sigma and "
                    f"Snort rule generation.",
        epilog="Dynamic analysis EXECUTES the sample. On a physical computer ADAPT runs it in a disposable Windows "
               "Sandbox VM when that is available (see 'adapt-cli env'); otherwise only analyse malware inside an "
               "isolated virtual machine.",
    )
    parser.add_argument("--version", action="version", version=f"{APP_NAME} {__version__}")
    parser.add_argument("-c", "--config", help="use this configuration file instead of the default config.yaml")
    parser.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    parser.add_argument("-q", "--quiet", action="store_true", help="only warnings and the final summary")
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    p = sub.add_parser("analyze", aliases=["a"], help="analyse one or more files")
    p.add_argument("paths", nargs="+", help="files, folders or wildcards")
    p.add_argument("-r", "--recursive", action="store_true", help="recurse into folders")
    p.add_argument("-o", "--out", help="output folder (default: <ADAPT>\\reports)")
    p.add_argument("-t", "--timeout", type=int, help="seconds the sample may run (default from config: 60)")
    p.add_argument("--no-static", action="store_true", help="skip static analysis")
    p.add_argument("--no-dynamic", action="store_true", help="skip dynamic analysis (do not execute the sample)")
    p.add_argument("--rules", default=None,
                   help="comma separated rule types to generate (yara,sigma,snort or 'none'); default: all")
    p.add_argument("--args", dest="arguments", default="", help="command line arguments passed to the sample")
    p.add_argument("--method", choices=EXEC_METHODS, default="auto", help="how to execute the sample")
    p.add_argument("--export", dest="dll_export", default="", help="DLL export to call (rundll32)")
    p.add_argument("--baseline", type=int, help="seconds of background noise to record before launching")
    p.add_argument("--settle", type=int, help="seconds to wait after termination so logs can flush")
    p.add_argument("--no-kill", action="store_true", help="do not terminate the sample's processes at the end")
    p.add_argument("--allow-host", action="store_true",
                   help="allow dynamic analysis on a physical (non-VM) host - DANGEROUS")
    vm_group = p.add_mutually_exclusive_group()
    vm_group.add_argument("--vm", dest="vm_mode", action="store_const", const="always", default="",
                          help="run the sample in a disposable VM (Windows Sandbox); if the VM cannot be used the "
                               "dynamic phase is skipped - the sample is never executed on this computer")
    vm_group.add_argument("--no-vm", dest="vm_mode", action="store_const", const="never", default="",
                          help="do not use the disposable VM (execute the sample on this machine)")
    p.add_argument("--enable", default="", help="comma separated plugins to enable for this run")
    p.add_argument("--disable", default="", help="comma separated plugins to disable for this run")
    p.add_argument("--only", default="",
                   help="comma separated plugins to run exclusively (all other plugins are disabled)")
    p.add_argument("--set", dest="overrides", action="append", default=[], metavar="KEY=VALUE",
                   help="override a configuration value for this run (YAML value), e.g. --set dynamic.timeout=30")
    p.add_argument("--json", action="store_true", help="print a JSON summary at the end")

    p = sub.add_parser("rules", help="regenerate detection rules from a saved report.json")
    p.add_argument("report", help="report.json or the analysis folder containing it")
    p.add_argument("--rules", default=None, help="comma separated rule types (default: all)")
    p.add_argument("--signatures", action="store_true", help="re-evaluate behaviour signatures first")
    p.add_argument("--no-report", action="store_true", help="do not rewrite the HTML/JSON reports")
    p.add_argument("--set", dest="overrides", action="append", default=[], metavar="KEY=VALUE",
                   help="override a configuration value (YAML value), e.g. --set rules.sigma.level=critical")

    p = sub.add_parser("report", help="re-render reports (HTML/JSON) from a saved report.json")
    p.add_argument("report", help="report.json or the analysis folder containing it")
    p.add_argument("--signatures", action="store_true", help="re-evaluate behaviour signatures first")
    p.add_argument("--set", dest="overrides", action="append", default=[], metavar="KEY=VALUE",
                   help="override a configuration value (YAML value), e.g. --set plugins.html_report.max_rows=500")

    p = sub.add_parser("plugins", help="list plugins and their status")
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("tools", help="show detected external tools (Ghidra, tshark, Sysmon, ...)")
    p.add_argument("--json", action="store_true")
    sub.add_parser("env", help="show environment information (admin, VM detection, Sysmon)")

    p = sub.add_parser("config", help="show or change configuration")
    p.add_argument("--path", action="store_true", help="print the configuration file path")
    p.add_argument("--get", metavar="KEY", help="print one value (dotted key)")
    p.add_argument("--set", dest="assign", action="append", default=[], metavar="KEY=VALUE",
                   help="persist a value in the user configuration (YAML value)")
    p.add_argument("--unset", action="append", default=[], metavar="KEY",
                   help="restore a value to its bundled default (removes the override)")

    p = sub.add_parser("gui", help="start the graphical user interface")
    p.add_argument("samples", nargs="*", help="files to add to the queue on start-up")
    p.add_argument("--theme", choices=("dark", "light"), help="theme for this session (not saved)")

    p = sub.add_parser("guest", help="internal: guest agent that runs inside the disposable VM")
    p.add_argument("job", help="job.json written by the host")
    p.add_argument("--out", required=True, help="output folder shared with the host")
    p.add_argument("--allow-host", action="store_true",
                   help="testing only: also run when this computer does not look like a VM - DANGEROUS")
    return parser


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------


def _parse_value(text: str):
    import yaml

    try:
        return yaml.safe_load(text)
    except Exception:
        return text


def _apply_assignments(config, assignments: list[str]) -> None:
    for item in assignments:
        if "=" not in item:
            raise SystemExit(f"invalid KEY=VALUE: {item!r}")
        key, value = item.split("=", 1)
        config.set(key.strip(), _parse_value(value.strip()))


def _rule_types(value: Optional[str]) -> list[str]:
    if value is None:
        return list(RULE_TYPES)
    value = value.strip().lower()
    if value in ("", "none", "no", "off"):
        return []
    types = [t.strip() for t in value.split(",") if t.strip()]
    return types


def expand_paths(items: list[str], recursive: bool = False) -> list[str]:
    files: list[str] = []
    for item in items:
        candidates = glob.glob(item, recursive=recursive) if any(c in item for c in "*?[") else [item]
        if not candidates:
            logging.getLogger("adapt.cli").warning("No match for %s", item)
        for cand in candidates:
            path = Path(cand)
            if path.is_dir():
                iterator = path.rglob("*") if recursive else path.iterdir()
                files.extend(str(p) for p in sorted(iterator) if p.is_file())
            elif path.is_file():
                files.append(str(path))
            else:
                logging.getLogger("adapt.cli").warning("Not found: %s", cand)
    seen: set[str] = set()
    unique = []
    for f in files:
        key = os.path.normcase(os.path.abspath(f))
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique


def _load_config(args):
    if args.config:
        os.environ["ADAPT_CONFIG"] = str(Path(args.config).resolve())
    from adapt.core.config import Config

    return Config()


def _setup_logging(args, config, bus=None):
    from adapt.core.logsetup import setup_logging

    level = "DEBUG" if args.verbose else ("WARNING" if args.quiet else config.get("general.log_level", "INFO"))
    setup_logging(level, console=True, bus=bus)


def _print(text: str = "") -> None:
    try:
        print(text, flush=True)
    except UnicodeEncodeError:
        print(text.encode("ascii", "replace").decode("ascii"), flush=True)


class _ProgressPrinter:
    """Prints concise progress lines for stage changes."""

    def __init__(self, quiet: bool):
        self.quiet = quiet
        self.last_stage = ""
        self.last_message = ""
        self.last_time = 0.0
        self.last_wait = 0.0

    def __call__(self, event: str, payload: dict) -> None:
        from adapt.core.events import EV_PROGRESS, EV_SAMPLE_FINISHED, EV_SAMPLE_STARTED

        if event == EV_SAMPLE_STARTED and not self.quiet:
            _print(f"\n[{payload['sample_index'] + 1}/{payload['sample_count']}] {payload['name']}")
            _print(f"    output: {payload['output_dir']}")
        elif event == EV_PROGRESS and not self.quiet:
            stage = payload.get("stage", "")
            message = str(payload.get("message", "") or "")
            plain = message[4:] if message.startswith("VM: ") else message  # dynamic phase inside the VM
            now = time.time()
            if stage == "dynamic" and plain.startswith("Sample running"):
                if now - self.last_time < 10:
                    return
            elif stage == "vm":  # disposable VM: every step matters, but rate-limit the boot wait
                if message.startswith("Waiting for"):
                    if now - self.last_wait < 15:
                        return
                    self.last_wait = now
                elif stage == self.last_stage and message == self.last_message:
                    return
            elif stage == self.last_stage:
                return
            self.last_stage = stage
            self.last_message = message
            self.last_time = now
            _print(f"    [{payload.get('percent', 0):5.1f}%] {stage}: {message}")
        elif event == EV_SAMPLE_FINISHED:
            report = payload.get("report")
            if report is None:
                return
            _print(f"    verdict: {report.verdict.upper()}  score: {report.score}/100  findings: "
                   f"{len(report.findings)}  rules: {len(report.rules)}  errors: {len(report.errors)}")
            vm_line = _vm_result_line(report)
            if vm_line:
                _print(f"    vm:      {vm_line}")
            if payload.get("html_report"):
                _print(f"    report:  {payload['html_report']}")


def _vm_result_line(report) -> str:
    """One line about the disposable VM run of a sample ('' when no VM was involved)."""
    from adapt.core.vm.display import vm_rows

    dynamic = report.dynamic if isinstance(getattr(report, "dynamic", None), dict) else {}
    rows = dict(vm_rows(dynamic.get("vm")))
    if not rows:
        return ""
    extra = [f"{label} {rows[key]}" for key, label in (("Start-up time", "start-up"), ("Time in the VM", "in VM"))
             if rows.get(key)]
    if rows.get("Networking", "").startswith("ON"):
        extra.append("networking ON")
    return f"{rows.get('Provider', 'disposable VM')}: {rows.get('Result', '')}" + \
        (f" ({', '.join(extra)})" if extra else "")


# --------------------------------------------------------------------------
# commands
# --------------------------------------------------------------------------


def cmd_analyze(args, config) -> int:
    from adapt.core.context import AnalysisOptions
    from adapt.core.events import EventBus
    from adapt.core.pipeline import AnalysisPipeline

    _apply_assignments(config, args.overrides)
    for name in filter(None, (n.strip() for n in args.enable.split(","))):
        config.set_plugin_enabled(name, True)
    for name in filter(None, (n.strip() for n in args.disable.split(","))):
        config.set_plugin_enabled(name, False)

    files = expand_paths(args.paths, args.recursive)
    if not files:
        _print("No files to analyse.")
        return 1

    bus = EventBus()
    _setup_logging(args, config)
    bus.subscribe(_ProgressPrinter(args.quiet))
    pipeline = AnalysisPipeline(config, bus=bus)
    env = pipeline.environment
    only = [n.strip() for n in args.only.split(",") if n.strip()]
    if only:
        known = pipeline.plugins.names()
        for name in only:
            if name not in known:
                logging.getLogger("adapt.cli").warning("--only: unknown plugin %r", name)
        keep = set(only) | {"json_report"}  # report.json is always written
        for name in known:
            config.set_plugin_enabled(name, name in keep)

    options = AnalysisOptions(
        static=not args.no_static and bool(config.get("analysis.static", True)),
        dynamic=not args.no_dynamic and bool(config.get("analysis.dynamic", True)),
        timeout=args.timeout or int(config.get("dynamic.timeout", 60)),
        baseline_seconds=args.baseline if args.baseline is not None else int(config.get("dynamic.baseline_seconds", 0)),
        settle_seconds=args.settle if args.settle is not None else int(config.get("dynamic.settle_seconds", 3)),
        exit_grace_seconds=int(config.get("dynamic.exit_grace_seconds", 5)),
        kill_after=not args.no_kill and bool(config.get("dynamic.kill_after", True)),
        arguments=args.arguments,
        execution_method=args.method,
        dll_export=args.dll_export,
        allow_physical_host=args.allow_host,
        vm_mode=args.vm_mode or "",
        rule_types=_rule_types(args.rules) if args.rules is not None else list(
            config.list_of("analysis.rule_types") or RULE_TYPES),
        output_dir=args.out or "",
    )

    decision = None
    if options.dynamic:
        from adapt.core import vm

        decision = vm.decide(config, options, env)

    if not args.quiet:
        _print(f"{APP_FULL_NAME} {__version__}")
        _print(f"Host: {env.isolation_summary} | admin: {'yes' if env.is_admin else 'no'} | "
               f"Sysmon: {'running' if env.sysmon_running else 'not running'}")
        _print(f"Samples: {len(files)} | static: {options.static} | dynamic: {options.dynamic} | "
               f"timeout: {options.timeout}s | rules: {', '.join(options.rule_types) or 'none'}")
        if decision is not None:
            for line in _vm_decision_lines(decision, config, env):
                _print(line)

    if options.dynamic and not env.is_vm and not options.allow_physical_host:
        answer: dict[str, bool] = {}

        def confirm(_ctx) -> bool:
            if "value" not in answer:
                if sys.stdin is not None and sys.stdin.isatty():
                    _print("\n!!! WARNING: this machine does not look like a virtual machine.")
                    vm_decision = getattr(_ctx, "shared", {}).get("vm_decision") if _ctx is not None else None
                    if vm_decision is not None and vm_decision.provider is not None and vm_decision.reason:
                        _print(f"!!! A disposable {vm_decision.title} cannot be used: {vm_decision.reason}")
                        if vm_decision.hint:
                            _print(f"!!! {vm_decision.hint}")
                    _print("!!! Dynamic analysis EXECUTES the sample and may infect this computer.")
                    try:
                        reply = input("!!! Type YES to execute samples on this host anyway: ")
                    except EOFError:
                        reply = ""
                    answer["value"] = reply.strip() == "YES"
                else:
                    answer["value"] = False
            return answer["value"]

        pipeline.confirm_physical_host = confirm

    try:
        results = pipeline.analyze_batch(files, options)
    except KeyboardInterrupt:
        pipeline.cancel.cancel()
        _print("Cancelled.")
        return 130

    if args.json:
        summary = [{
            "sample": c.report.sample.name, "sha256": c.report.sample.sha256, "verdict": c.report.verdict,
            "score": c.report.score, "findings": [f.name for f in c.report.findings],
            "rules": len(c.report.rules), "output_dir": str(c.output_dir),
            "html_report": c.shared.get("html_report", ""), "errors": len(c.report.errors),
        } for c in results]
        _print(json.dumps(summary, indent=2))
    elif len(results) > 1:
        _print("\nSummary")
        for c in results:
            _print(f"  {c.report.verdict.upper():10} {c.report.score:3}  {c.report.sample.name}")
        _print(f"Output: {results[0].output_dir.parent}")
    return 0 if results else 1


def _vm_decision_lines(decision, config, env) -> list[str]:
    """Human readable 'where does the sample run' lines for the analyze banner."""
    from adapt.core.config import as_bool

    networking = ("ON - the sample can reach the internet" if as_bool(config.get("vm.networking", False), False)
                  else "off")
    if decision.use:
        return [f"Dynamic analysis: in a disposable {decision.title} (networking {networking}) - the sample is "
                f"not executed on this computer"]
    # decision.title is the generic "disposable VM" when the provider could not even be created (vm.provider typo)
    name = decision.title if decision.provider is not None else ""
    if decision.mode == "always":
        what = f"{name} cannot be used" if name else "none can be used"
        lines = [f"Dynamic analysis: SKIPPED - a disposable VM is required but {what}: {decision.reason}"]
    elif env.is_vm:
        lines = ["Dynamic analysis: on this machine (it is a virtual machine)"]
    elif decision.mode == "never":
        lines = ["Dynamic analysis: on THIS computer (disposable VM disabled)"]
    else:
        lines = [f"Dynamic analysis: disposable {name or 'VM'} not available - {decision.reason}"]
    if decision.hint and not decision.use:
        lines.append(f"    {decision.hint}")
    return lines


def _vm_summary_lines(summary: dict) -> list[str]:
    title = summary.get("title") or summary.get("provider") or "disposable VM"
    if summary.get("available"):
        lines = [f"Disposable VM ({title}): available"]
    else:
        lines = [f"Disposable VM ({title}): NOT available - {summary.get('reason') or 'unknown reason'}"]
        if summary.get("hint"):
            lines.append(f"    {summary['hint']}")
    lines.append(f"    mode: {summary.get('mode', 'auto')} | networking: "
                 f"{'ON' if summary.get('networking') else 'off'} (setting vm.networking)")
    return lines


def cmd_reprocess(args, config, rules: bool, reports: bool) -> int:
    from adapt.core.context import AnalysisOptions
    from adapt.core.events import EventBus
    from adapt.core.pipeline import AnalysisPipeline

    _apply_assignments(config, getattr(args, "overrides", None) or [])
    _setup_logging(args, config)
    pipeline = AnalysisPipeline(config, bus=EventBus())
    options = None
    if getattr(args, "rules", None) is not None:
        from adapt.core.models import AnalysisReport

        path = Path(args.report)
        report = AnalysisReport.load(path / "report.json" if path.is_dir() else path)
        saved = report.meta.get("options") or {}
        options = AnalysisOptions(**{k: v for k, v in saved.items() if k in AnalysisOptions.__dataclass_fields__})
        options.rule_types = _rule_types(args.rules)
    ctx = pipeline.reprocess(args.report, options, signatures=args.signatures, rules=rules, reports=reports)
    if rules:
        counts: dict[str, int] = {}
        for r in ctx.report.rules:
            counts[r.rule_type] = counts.get(r.rule_type, 0) + 1
        _print("Rules: " + (", ".join(f"{k}={v}" for k, v in sorted(counts.items())) or "none"))
        _print(f"Folder: {ctx.rules_dir}")
    if reports and ctx.shared.get("html_report"):
        _print(f"Report: {ctx.shared['html_report']}")
    return 0


def cmd_plugins(args, config) -> int:
    from adapt.core.plugin import CATEGORY_TITLES
    from adapt.core.registry import PluginManager

    _setup_logging(args, config)
    manager = PluginManager(config)
    manager.discover()
    info = manager.describe_all()
    if args.json:
        _print(json.dumps({"plugins": info, "load_errors": manager.load_errors}, indent=2, default=str))
        return 1 if manager.load_errors else 0
    current = None
    for item in info:
        if item.get("category") != current:
            current = item.get("category")
            _print(f"\n{CATEGORY_TITLES.get(current, current)}")
        flags = []
        if not item.get("enabled", True):
            flags.append("disabled")
        if item.get("requires_admin"):
            flags.append("admin")
        if item.get("origin") != "builtin":
            flags.append(f"external: {item.get('origin')}")
        _print(f"  {item['name']:24} {item.get('title', ''):34} {' | '.join(flags)}")
    if manager.load_errors:
        _print("\nLoad errors:")
        for err in manager.load_errors:
            _print(f"  {err.get('source')}: {err.get('error')}")
        return 1  # non-zero so build scripts / CI notice broken plugins
    return 0


def cmd_tools(args, config) -> int:
    from adapt.core.tools import ToolLocator

    from adapt.core import vm

    locator = ToolLocator(config)
    found = locator.detect_all()
    summary = vm.availability_summary(config)
    if getattr(args, "json", False):
        _print(json.dumps({"tools": found, "invalid_settings": dict(locator.invalid), "vm": summary}, indent=2,
                          default=str))
        return 0
    for name, path in found.items():
        _print(f"  {name:10} {path or '-- not found --'}")
    if locator.invalid:
        _print("\nInvalid tool settings (ignored, auto-detection used instead):")
        for name, value in locator.invalid.items():
            _print(f"  tools.{name} = {value}")
    _print()
    for line in _vm_summary_lines(summary):
        _print(line)
    return 0


def cmd_env(args, config) -> int:
    from adapt.core.environment import detect_environment

    from adapt.core import vm

    env = detect_environment()
    _print(json.dumps(env.to_dict(), indent=2))
    _print(f"\n{env.isolation_summary}")
    for line in _vm_summary_lines(vm.availability_summary(config)):
        _print(line)
    return 0


def cmd_config(args, config) -> int:
    unset = list(getattr(args, "unset", None) or [])
    if args.path or not (args.get or args.assign or unset):
        _print(str(config.user_file))
    if args.get:
        value = config.get(args.get)
        _print(json.dumps(value, indent=2, default=str) if isinstance(value, (dict, list)) else str(value))
    if args.assign or unset:
        for key in unset:
            config.unset(key)
        if args.assign:
            _apply_assignments(config, args.assign)
        _print(f"Saved {config.save()}")
    return 0


def cmd_gui(args) -> int:
    from adapt.gui.app import run

    argv: list[str] = []
    if getattr(args, "config", None):
        argv += ["-c", args.config]
    if getattr(args, "theme", None):
        argv += ["--theme", args.theme]
    samples = list(getattr(args, "samples", None) or [])
    if samples:
        argv += ["--"] + samples
    return run(argv)


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 2
    if args.command == "gui":
        return cmd_gui(args)
    if args.command == "guest":  # inside the disposable VM; the configuration comes from the job file
        from adapt.core.vm.guest import run_guest

        return run_guest(args.job, args.out, allow_host=args.allow_host, verbose=args.verbose)
    config = _load_config(args)
    try:
        if args.command in ("analyze", "a"):
            return cmd_analyze(args, config)
        if args.command == "rules":
            return cmd_reprocess(args, config, rules=True, reports=not args.no_report)
        if args.command == "report":
            return cmd_reprocess(args, config, rules=False, reports=True)
        if args.command == "plugins":
            return cmd_plugins(args, config)
        if args.command == "tools":
            return cmd_tools(args, config)
        if args.command == "env":
            return cmd_env(args, config)
        if args.command == "config":
            return cmd_config(args, config)
    except KeyboardInterrupt:
        return 130
    parser.print_help()
    return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
