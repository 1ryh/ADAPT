"""Mandiant FLARE FLOSS - obfuscated string recovery (optional external tool).

Runs ``floss -j`` on PE samples and keeps the decoded, stack and tight strings
(static strings are already covered by the ``strings`` plugin; enable them
with the ``include_static`` option). Indicators found in the recovered
strings are added with source ``static:floss``.
"""

from __future__ import annotations

import json
from typing import Any, Optional

from adapt.core import utils
from adapt.core.plugin import PluginOption, PluginSkipped, PluginUnavailable, StaticAnalyzer
from adapt.plugins.static._static_common import (DECODED_CONFIDENCE, PE_CATEGORIES, add_iocs, as_bool, as_int,
                                                 as_list, extract_all)

#: FLOSS result list -> report key
KINDS = (("decoded_strings", "decoded"), ("stack_strings", "stack"), ("tight_strings", "tight"),
         ("static_strings", "static"), ("language_strings", "language"))
MAX_STRING_CHARS = 2000


def _json_from_output(text: str) -> Optional[dict]:
    text = (text or "").strip()
    if not text:
        return None
    for start in (0, text.find("{")):
        if start < 0:
            continue
        try:
            doc = json.loads(text[start:])
        except ValueError:
            continue
        if isinstance(doc, dict):
            return doc
    return None


def _int(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 0)
        except ValueError:
            return None
    return None


def _item(raw: Any, kind: str) -> Optional[dict[str, Any]]:
    """Normalise one FLOSS string entry (dict in v2/v3, plain string in v1)."""
    if isinstance(raw, str):
        value, data = raw, {}
    elif isinstance(raw, dict):
        value, data = raw.get("string"), raw
    else:
        return None
    if not isinstance(value, str) or not value.strip():
        return None
    out: dict[str, Any] = {"string": value[:MAX_STRING_CHARS]}
    if data.get("encoding"):
        out["encoding"] = str(data["encoding"])
    if kind == "decoded":
        for key in ("address", "decoding_routine", "decoded_at"):
            num = _int(data.get(key))
            if num is not None:
                out[key] = num
        if data.get("address_type"):
            out["address_type"] = str(data["address_type"])
    elif kind in ("stack", "tight"):
        for key in ("function", "program_counter", "frame_offset"):
            num = _int(data.get(key))
            if num is not None:
                out[key] = num
    else:
        num = _int(data.get("offset"))
        if num is not None:
            out["offset"] = num
    return out


def parse_floss_json(doc: dict[str, Any], max_strings: int = 2000,
                     include_static: bool = False) -> dict[str, Any]:
    """Summarise a FLOSS result (v2/v3 ``-j`` layout; v1 lists of plain strings are accepted too).

    Returns ``{version, counts{decoded, stack, tight[, static, language]}, decoded_strings[{string, address,
    encoding, decoding_routine}], stack_strings[{string, function, encoding}], tight_strings[...],
    [static_strings], truncated{kind: total}}``. Duplicate strings are removed per list.
    """
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    strings = doc.get("strings") if isinstance(doc.get("strings"), dict) else {}
    result: dict[str, Any] = {"version": str(meta.get("version") or ""), "counts": {}}
    if meta.get("language"):
        result["language"] = str(meta["language"])
    truncated: dict[str, int] = {}
    for key, kind in KINDS:
        if kind == "static" and not include_static:
            continue
        raw = strings.get(key)
        if isinstance(raw, dict):  # FLOSS v1 decoded strings: {function: [strings]}
            raw = [s for values in raw.values() if isinstance(values, list) for s in values]
        if not isinstance(raw, list):
            if kind in ("decoded", "stack", "tight"):
                result["counts"][kind] = 0
                result[key] = []
            continue
        items: list[dict[str, Any]] = []
        seen: set[str] = set()
        total = 0
        for entry in raw:
            item = _item(entry, kind)
            if item is None or item["string"] in seen:
                continue
            seen.add(item["string"])
            total += 1
            if len(items) < max_strings:
                items.append(item)
        result["counts"][kind] = total
        result[key] = items
        if total > len(items):
            truncated[kind] = total
    if truncated:
        result["truncated"] = truncated
    return result


def recovered_text(result: dict[str, Any]) -> str:
    """Decoded + stack + tight (+ language) strings joined by newlines (IOC extraction input)."""
    parts: list[str] = []
    for key, kind in KINDS:
        if kind == "static":
            continue
        parts.extend(item["string"] for item in result.get(key) or [] if isinstance(item, dict))
    return "\n".join(parts)


def _locate(plugin: "FlossAnalyzer", ctx) -> Optional[str]:
    if ctx is not None and getattr(ctx, "tools", None) is not None:
        return ctx.tools.find("floss")
    try:
        from adapt.core.tools import ToolLocator
        return ToolLocator(plugin.config).find("floss")
    except Exception:  # pragma: no cover - defensive
        return None


class FlossAnalyzer(StaticAnalyzer):
    name = "floss"
    title = "FLOSS strings"
    description = ("Runs Mandiant FLARE FLOSS (optional external tool) to recover decoded, stack and tight "
                   "strings from executables and extracts indicators from them.")
    order = 75
    version = "1.0"
    options = [
        PluginOption("timeout", "int", 300, "Timeout (s)", "Maximum run time of FLOSS in seconds.",
                     minimum=10, maximum=7200),
        PluginOption("include_static", "bool", False, "Include static strings",
                     "Also let FLOSS extract static strings (the strings plugin already does this)."),
        PluginOption("min_length", "int", 0, "Minimum length", "FLOSS -n minimum string length (0 = FLOSS default).",
                     minimum=0, maximum=100),
        PluginOption("max_strings", "int", 2000, "Max strings per type", "Cap per string type in the report.",
                     minimum=10, maximum=200000),
        PluginOption("extra_args", "list", [], "Extra arguments", "Additional command line arguments for FLOSS."),
        PluginOption("extract_iocs", "bool", True, "Extract IOCs", "Add indicators found in the recovered strings."),
        PluginOption("save_json", "bool", True, "Save raw JSON", "Save FLOSS's JSON output as artifacts/floss.json."),
    ]

    def applies_to(self, ctx) -> bool:
        return ctx.sample.category in PE_CATEGORIES

    def check_available(self, ctx=None) -> tuple[bool, str]:
        if not _locate(self, ctx):
            return False, "FLOSS not found (set tools.floss or install it to C:\\Tools\\floss)"
        return True, ""

    def build_args(self, exe: str, sample: str) -> list[str]:
        args = [exe, "-j", "-q"]
        if not as_bool(self.opt("include_static", False), False):
            args += ["--no", "static"]
        min_len = as_int(self.opt("min_length", 0), 0)
        if min_len > 0:
            args += ["-n", str(min_len)]
        args += as_list(self.opt("extra_args", []))
        args.append(sample)
        return args

    def run(self, ctx) -> None:
        exe = _locate(self, ctx)
        if not exe:
            raise PluginUnavailable("FLOSS not found (set tools.floss or install it to C:\\Tools\\floss)")
        timeout = max(10, as_int(self.opt("timeout", 300), 300))
        include_static = as_bool(self.opt("include_static", False), False)
        self.log.info("Running FLOSS (timeout %d s)", timeout)
        res = utils.run_command(self.build_args(exe, str(ctx.sample_path)), timeout=timeout)
        info: dict[str, Any] = {"path": exe, "returncode": res.returncode, "duration": round(res.duration, 2)}
        if res.timed_out:
            ctx.report.static["floss"] = dict(info, error=f"timed out after {timeout} s", timed_out=True)
            raise RuntimeError(f"FLOSS timed out after {timeout} s (option plugins.floss.timeout)")
        doc = _json_from_output(res.stdout)
        if doc is None:
            tail = (res.stderr or res.stdout or "").strip().splitlines()[-3:]
            message = " | ".join(t.strip() for t in tail)[:400] or f"exit code {res.returncode}"
            ctx.report.static["floss"] = dict(info, error=message)
            if res.returncode in (0, -1):
                raise RuntimeError(f"FLOSS produced no JSON output: {message}")
            raise PluginSkipped(f"FLOSS could not analyse the sample: {message}")
        result = parse_floss_json(doc, max(10, as_int(self.opt("max_strings", 2000), 2000)), include_static)
        result.update(info)
        if as_bool(self.opt("save_json", True), True):
            try:
                out = ctx.artifact_path("floss.json")
                out.write_text(json.dumps(doc, indent=1), encoding="utf-8")
                ctx.add_artifact("other", out, "FLOSS JSON result")
                result["artifact"] = str(out)
            except OSError as exc:
                self.log.warning("cannot save floss.json: %s", exc)
        ctx.report.static["floss"] = result
        if as_bool(self.opt("extract_iocs", True), True):
            self.add_indicators(ctx, result)
        counts = result.get("counts", {})
        self.log.info("FLOSS: %d decoded, %d stack, %d tight strings", counts.get("decoded", 0),
                      counts.get("stack", 0), counts.get("tight", 0))

    @staticmethod
    def add_indicators(ctx, result: dict[str, Any]) -> dict[str, list[str]]:
        text = recovered_text(result)
        if not text:
            return {}
        found = extract_all(text)
        return add_iocs(ctx, found, "static:floss", context="FLOSS recovered string",
                        confidences=DECODED_CONFIDENCE, paths="dropped")
