"""Mandiant capa capability detection (optional external tool).

Runs ``capa -j`` on PE / ELF samples, keeps a compact summary of the matched
capabilities with their MITRE ATT&CK and MBC mappings and creates one finding
per ATT&CK technique. The raw JSON is saved as ``artifacts/capa.json``.
"""

from __future__ import annotations

import json
import re
from typing import Any, Optional

from adapt.core import utils
from adapt.core.models import Finding
from adapt.core.plugin import PluginOption, PluginSkipped, PluginUnavailable, StaticAnalyzer
from adapt.plugins.static._static_common import PE_CATEGORIES, as_bool, as_int, as_list

ATTACK_ID_RE = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b")
MBC_ID_RE = re.compile(r"\b([A-Z]\d{4}(?:\.[A-Za-z]?\d{2,3})?)\b")
CAPA_CATEGORIES = PE_CATEGORIES + ("elf",)


def _json_from_output(text: str) -> Optional[dict]:
    """Parse capa's JSON output (tolerates banner / log lines before the document)."""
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


def _split_label(label: str) -> tuple[list[str], str]:
    """``"Tactic::Technique::Sub [T1234.001]"`` -> (parts, id)."""
    label = str(label or "")
    ident = ""
    m = re.search(r"\[([^\]]+)\]\s*$", label)
    if m:
        ident = m.group(1).strip()
        label = label[:m.start()].strip()
    parts = [p.strip() for p in label.split("::") if p.strip()]
    return parts, ident


def _attack_entries(meta: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    raw = meta.get("attack")
    if raw is None:
        raw = meta.get("att&ck") or []
    for item in raw if isinstance(raw, list) else [raw]:
        if isinstance(item, dict):
            ident = str(item.get("id") or "")
            parts = [str(p) for p in item.get("parts") or []]
            entry = {"id": ident, "tactic": str(item.get("tactic") or (parts[0] if parts else "")),
                     "technique": str(item.get("technique") or (parts[1] if len(parts) > 1 else "")),
                     "subtechnique": str(item.get("subtechnique") or (parts[2] if len(parts) > 2 else ""))}
        else:
            parts, ident = _split_label(str(item))
            entry = {"id": ident, "tactic": parts[0] if parts else "",
                     "technique": parts[1] if len(parts) > 1 else "",
                     "subtechnique": parts[2] if len(parts) > 2 else ""}
        m = ATTACK_ID_RE.search(entry["id"] or str(item))
        if not m:
            continue
        entry["id"] = m.group(1).upper()
        if all(e["id"] != entry["id"] for e in out):
            out.append(entry)
    return out


def _mbc_entries(meta: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    raw = meta.get("mbc") or []
    for item in raw if isinstance(raw, list) else [raw]:
        if isinstance(item, dict):
            ident = str(item.get("id") or "")
            parts = [str(p) for p in item.get("parts") or []]
            entry = {"id": ident, "objective": str(item.get("objective") or (parts[0] if parts else "")),
                     "behavior": str(item.get("behavior") or (parts[1] if len(parts) > 1 else "")),
                     "method": str(item.get("method") or (parts[2] if len(parts) > 2 else ""))}
        else:
            parts, ident = _split_label(str(item))
            entry = {"id": ident, "objective": parts[0] if parts else "",
                     "behavior": parts[1] if len(parts) > 1 else "", "method": parts[2] if len(parts) > 2 else ""}
        m = MBC_ID_RE.search(entry["id"])
        if not m:
            continue
        entry["id"] = m.group(1)
        if all(e["id"] != entry["id"] for e in out):
            out.append(entry)
    return out


def _match_count(matches: Any) -> int:
    if isinstance(matches, (list, dict)):
        return len(matches)
    return 0


def parse_capa_json(doc: dict[str, Any], max_capabilities: int = 1000) -> dict[str, Any]:
    """Summarise a capa result document (v7+ layout; v1-v6 ``att&ck`` strings are accepted too).

    Returns ``{version, capabilities[{name, namespace, attack[], mbc[], matches}], attack[],
    attack_details[{id, tactic, technique, subtechnique, capabilities[]}], mbc[], mbc_details[...],
    format, arch, os, limitations[], capability_count}``. Library and sub-scope rules are skipped.
    """
    meta = doc.get("meta") if isinstance(doc.get("meta"), dict) else {}
    analysis = meta.get("analysis") if isinstance(meta.get("analysis"), dict) else {}
    rules = doc.get("rules") if isinstance(doc.get("rules"), dict) else {}
    caps: list[dict[str, Any]] = []
    attack: dict[str, dict[str, Any]] = {}
    mbc: dict[str, dict[str, Any]] = {}
    limitations: list[str] = []
    for key, rule in rules.items():
        if not isinstance(rule, dict):
            continue
        rmeta = rule.get("meta") if isinstance(rule.get("meta"), dict) else {}
        if rmeta.get("lib") or rmeta.get("is_subscope_rule") or rmeta.get("capa/subscope-rule"):
            continue
        name = str(rmeta.get("name") or key)
        namespace = str(rmeta.get("namespace") or "")
        if namespace.startswith("internal/limitation"):
            limitations.append(name)
        att = _attack_entries(rmeta)
        mb = _mbc_entries(rmeta)
        caps.append({"name": name, "namespace": namespace, "attack": [a["id"] for a in att],
                     "mbc": [m["id"] for m in mb], "matches": _match_count(rule.get("matches"))})
        for a in att:
            entry = attack.setdefault(a["id"], dict(a, capabilities=[]))
            if name not in entry["capabilities"]:
                entry["capabilities"].append(name)
        for m in mb:
            entry = mbc.setdefault(m["id"], dict(m, capabilities=[]))
            if name not in entry["capabilities"]:
                entry["capabilities"].append(name)
    caps.sort(key=lambda c: (c["namespace"], c["name"]))
    result: dict[str, Any] = {
        "version": str(meta.get("version") or ""),
        "capabilities": caps[:max_capabilities],
        "attack": sorted(attack),
        "attack_details": [attack[k] for k in sorted(attack)],
        "mbc": sorted(mbc),
        "mbc_details": [mbc[k] for k in sorted(mbc)],
        "capability_count": len(caps),
        "format": str(analysis.get("format") or ""),
        "arch": str(analysis.get("arch") or ""),
        "os": str(analysis.get("os") or ""),
    }
    if limitations:
        result["limitations"] = limitations
    if len(caps) > max_capabilities:
        result["capabilities_truncated"] = len(caps)
    return result


def _locate(plugin: "CapaAnalyzer", ctx) -> Optional[str]:
    if ctx is not None and getattr(ctx, "tools", None) is not None:
        return ctx.tools.find("capa")
    try:
        from adapt.core.tools import ToolLocator
        return ToolLocator(plugin.config).find("capa")
    except Exception:  # pragma: no cover - defensive
        return None


class CapaAnalyzer(StaticAnalyzer):
    name = "capa"
    title = "capa capabilities"
    description = ("Runs Mandiant capa (optional external tool) on executables and maps the detected "
                   "capabilities to MITRE ATT&CK / MBC.")
    order = 70
    version = "1.0"
    options = [
        PluginOption("timeout", "int", 300, "Timeout (s)", "Maximum run time of capa in seconds.",
                     minimum=10, maximum=7200),
        PluginOption("rules_dir", "dir", "", "Rules folder",
                     "Custom capa rules folder (-r). Empty = the rules embedded in the capa executable."),
        PluginOption("signatures_dir", "dir", "", "Signatures folder",
                     "Custom FLIRT signatures folder (-s). Empty = capa default."),
        PluginOption("extra_args", "list", [], "Extra arguments", "Additional command line arguments for capa."),
        PluginOption("max_capabilities", "int", 1000, "Max capabilities", "Cap of capabilities kept in the report.",
                     minimum=10, maximum=100000),
        PluginOption("findings", "bool", True, "Create findings", "Create one finding per ATT&CK technique."),
        PluginOption("save_json", "bool", True, "Save raw JSON", "Save capa's JSON output as artifacts/capa.json."),
    ]

    def applies_to(self, ctx) -> bool:
        return ctx.sample.category in CAPA_CATEGORIES

    def check_available(self, ctx=None) -> tuple[bool, str]:
        if not _locate(self, ctx):
            return False, "capa not found (set tools.capa or install it to C:\\Tools\\capa)"
        return True, ""

    def build_args(self, exe: str, sample: str) -> list[str]:
        args = [exe, "-j", "-q"]
        rules_dir = str(self.opt("rules_dir", "") or "").strip()
        if rules_dir:
            args += ["-r", rules_dir]
        sig_dir = str(self.opt("signatures_dir", "") or "").strip()
        if sig_dir:
            args += ["-s", sig_dir]
        args += as_list(self.opt("extra_args", []))
        args.append(sample)
        return args

    def run(self, ctx) -> None:
        exe = _locate(self, ctx)
        if not exe:
            raise PluginUnavailable("capa not found (set tools.capa or install it to C:\\Tools\\capa)")
        timeout = max(10, as_int(self.opt("timeout", 300), 300))
        args = self.build_args(exe, str(ctx.sample_path))
        self.log.info("Running capa (timeout %d s)", timeout)
        res = utils.run_command(args, timeout=timeout)
        info: dict[str, Any] = {"path": exe, "returncode": res.returncode, "duration": round(res.duration, 2)}
        if res.timed_out:
            ctx.report.static["capa"] = dict(info, error=f"timed out after {timeout} s", timed_out=True)
            raise RuntimeError(f"capa timed out after {timeout} s (option plugins.capa.timeout)")
        doc = _json_from_output(res.stdout)
        if doc is None:
            tail = (res.stderr or res.stdout or "").strip().splitlines()[-3:]
            message = " | ".join(t.strip() for t in tail)[:400] or f"exit code {res.returncode}"
            ctx.report.static["capa"] = dict(info, error=message)
            if res.returncode in (0, -1):
                raise RuntimeError(f"capa produced no JSON output: {message}")
            # capa refuses packed / unsupported / corrupt files with a non-zero exit code
            raise PluginSkipped(f"capa could not analyse the sample: {message}")
        result = parse_capa_json(doc, max(10, as_int(self.opt("max_capabilities", 1000), 1000)))
        result.update(info)
        if as_bool(self.opt("save_json", True), True):
            try:
                out = ctx.artifact_path("capa.json")
                out.write_text(json.dumps(doc, indent=1), encoding="utf-8")
                ctx.add_artifact("other", out, "capa JSON result")
                result["artifact"] = str(out)
            except OSError as exc:
                self.log.warning("cannot save capa.json: %s", exc)
        ctx.report.static["capa"] = result
        if as_bool(self.opt("findings", True), True):
            self.add_findings(ctx, result)
        self.log.info("capa: %d capabilities, %d ATT&CK techniques", result["capability_count"],
                      len(result["attack"]))

    @staticmethod
    def add_findings(ctx, result: dict[str, Any]) -> None:
        for entry in result.get("attack_details", []):
            ident = entry["id"]
            label = "::".join(p for p in (entry.get("technique"), entry.get("subtechnique")) if p) or ident
            caps = entry.get("capabilities", [])
            tactic = entry.get("tactic") or ""
            ctx.report.add_finding(Finding(
                id=f"STATIC-capa-{ident}",
                name=f"capa: {label} ({ident})",
                description=(f"capa found {len(caps)} capabilit{'y' if len(caps) == 1 else 'ies'} mapped to "
                             f"MITRE ATT&CK {ident}" + (f" ({tactic})" if tactic else "") + "."),
                severity=5,
                category=(tactic.lower().replace(" ", "_") or "capability"),
                mitre=[ident],
                evidence=caps[:25],
                source="capa"))
