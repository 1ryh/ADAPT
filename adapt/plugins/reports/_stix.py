"""STIX 2.1 bundle builder for ADAPT IOCs (helper module, not a plugin).

All object ids are deterministic (``uuid5``) so regenerating the bundle from
the same ``report.json`` yields identical ids; timestamps are derived from the
analysis start time, so the whole bundle is reproducible.
"""

from __future__ import annotations

import hashlib
import json
import ntpath
import re
import uuid
from typing import Any, Iterable, Optional

from adapt.plugins.reports._common import ip_version, stix_timestamp, strip_ip_port

#: namespace of all ADAPT generated SDO/SRO ids
ADAPT_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://adapt.local/stix/2.1")
#: namespace defined by STIX 2.1 for deterministic SCO ids
STIX_SCO_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")

IDENTITY_NAME = "ADAPT"

CONFIDENCE = {"low": 15, "medium": 50, "high": 85}

_HIVES = {
    "HKLM": "HKEY_LOCAL_MACHINE",
    "HKCU": "HKEY_CURRENT_USER",
    "HKCR": "HKEY_CLASSES_ROOT",
    "HKU": "HKEY_USERS",
    "HKCC": "HKEY_CURRENT_CONFIG",
}

_HASH_PROPS = {"md5": ("MD5", 32), "sha1": ("SHA-1", 40), "sha256": ("SHA-256", 64)}

#: IOC types that can be expressed as STIX patterns
SUPPORTED_TYPES = ("domain", "ip", "url", "md5", "sha1", "sha256", "email", "registry_key", "mutex",
                   "file_path", "user_agent")


def _uuid5(namespace: uuid.UUID, name: str) -> uuid.UUID:
    """``uuid.uuid5`` that also accepts a lone surrogate (e.g. from a broken file name in the report).

    ``uuid.uuid5`` encodes the name as strict UTF-8 and raised UnicodeEncodeError, so a single such value stopped
    the whole bundle. Valid text gives exactly the same id as ``uuid.uuid5``.
    """
    digest = hashlib.sha1(namespace.bytes + name.encode("utf-8", "surrogatepass"), usedforsecurity=False).digest()
    return uuid.UUID(bytes=digest[:16], version=5)


def sdo_id(obj_type: str, *key: str) -> str:
    return f"{obj_type}--{_uuid5(ADAPT_NAMESPACE, '|'.join([obj_type, *key]))}"


def sco_id(obj_type: str, contributing: dict) -> str:
    canon = json.dumps(contributing, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return f"{obj_type}--{_uuid5(STIX_SCO_NAMESPACE, canon)}"


def escape_value(value: str) -> str:
    """Escape a string literal for a STIX pattern (backslash first, then quote)."""
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _cmp(path: str, value: str) -> str:
    return f"[{path} = '{escape_value(value)}']"


def expand_hive(key: str) -> str:
    k = key.strip().replace("/", "\\")
    head, sep, rest = k.partition("\\")
    full = _HIVES.get(head.upper().rstrip(":"))
    if full:
        return full + (sep + rest if sep else "")
    return k


def pattern_for(ioc_type: str, value: str) -> Optional[tuple[str, str]]:
    """Return ``(pattern, extra description)`` for an IOC or None when not expressible."""
    t = (ioc_type or "").lower()
    v = (value or "").strip()
    if not v or "\x00" in v:
        return None
    if t == "domain":
        return _cmp("domain-name:value", v.rstrip(".").lower()), ""
    if t == "ip":
        ip = strip_ip_port(v)
        cidr = re.fullmatch(r"([0-9a-fA-F:.]+)/(\d{1,3})", ip)
        version = ip_version(cidr.group(1) if cidr else ip)
        if version == 4:
            return _cmp("ipv4-addr:value", ip), ""
        if version == 6:
            return _cmp("ipv6-addr:value", ip), ""
        return None
    if t == "url":
        return _cmp("url:value", v), ""
    if t in _HASH_PROPS:
        prop, length = _HASH_PROPS[t]
        h = v.lower()
        if not re.fullmatch(r"[0-9a-f]{%d}" % length, h):
            return None
        path = f"file:hashes.{prop}" if prop == "MD5" else f"file:hashes.'{prop}'"
        return _cmp(path, h), ""
    if t == "email":
        if "@" not in v:
            return None
        return _cmp("email-addr:value", v), ""
    if t == "registry_key":
        return _cmp("windows-registry-key:key", expand_hive(v)), ""
    if t == "mutex":
        return _cmp("mutex:name", v), ""
    if t == "file_path":
        name = ntpath.basename(v.rstrip("\\/")) or v
        return _cmp("file:name", name), f"Full path: {v}"
    if t == "user_agent":
        return _cmp("network-traffic:extensions.'http-request-ext'.request_header.'User-Agent'", v), ""
    return None


# --------------------------------------------------------------------------
# bundle construction
# --------------------------------------------------------------------------


def identity_object(created: str) -> dict:
    return {
        "type": "identity",
        "spec_version": "2.1",
        "id": sdo_id("identity", IDENTITY_NAME),
        "created": created,
        "modified": created,
        "name": IDENTITY_NAME,
        "description": "ADAPT - Automated Dynamic Analysis & Profiling Toolkit (automated analysis output)",
        "identity_class": "system",
    }


def _sample_objects(report, identity_id: str, created: str) -> tuple[dict, Optional[dict]]:
    s = report.sample
    hashes = {}
    for key, (prop, length) in _HASH_PROPS.items():
        val = (getattr(s, key, "") or "").lower()
        if re.fullmatch(r"[0-9a-f]{%d}" % length, val):
            hashes[prop] = val
    file_obj = None
    if hashes:
        # STIX 2.1 section 2.9: ID contributing properties of file are hashes (one hash only, preference
        # MD5 > SHA-1 > SHA-256) and name - identical to python-stix2, so other tools derive the same id
        first = next(p for p in ("MD5", "SHA-1", "SHA-256") if p in hashes)
        contributing: dict[str, Any] = {"hashes": {first: hashes[first]}}
        if s.name:
            contributing["name"] = s.name
        file_obj = {"type": "file", "spec_version": "2.1", "id": sco_id("file", contributing),
                    "hashes": hashes}
        if s.name:
            file_obj["name"] = s.name
        if s.size:
            file_obj["size"] = int(s.size)
    key = s.sha256 or s.md5 or s.name or "unknown"
    desc = [f"Sample analysed by ADAPT: {s.name}", f"Verdict: {report.verdict} (score {report.score}/100)"]
    if s.file_type:
        desc.append(f"File type: {s.file_type}")
    for prop, val in hashes.items():
        desc.append(f"{prop}: {val}")
    malware = {
        "type": "malware",
        "spec_version": "2.1",
        "id": sdo_id("malware", key.lower()),
        "created_by_ref": identity_id,
        "created": created,
        "modified": created,
        "name": s.name or key,
        "description": "\n".join(desc),
        "is_family": False,
        "malware_types": ["unknown"],
    }
    if file_obj:
        malware["sample_refs"] = [file_obj["id"]]
    techniques = report.mitre_techniques() if hasattr(report, "mitre_techniques") else []
    refs = [{"source_name": "mitre-attack", "external_id": t,
             "url": "https://attack.mitre.org/techniques/" + t.replace(".", "/") + "/"}
            for t in techniques if re.fullmatch(r"T\d{4}(\.\d{3})?", t or "")]
    if refs:
        malware["external_references"] = refs
    return malware, file_obj


def _indicator(ioc, pattern: str, extra: str, identity_id: str, created: str, verdict: str,
               sample_name: str) -> dict:
    if ioc.whitelisted:
        types = ["benign"]
    elif verdict == "malicious":
        types = ["malicious-activity"]
    elif verdict == "suspicious":
        types = ["anomalous-activity"]
    else:
        types = ["unknown"]
    desc = [f"{ioc.type} observed while analysing {sample_name}"]
    if extra:
        desc.append(extra)
    if ioc.context:
        desc.append(f"Context: {ioc.context}")
    if ioc.sources:
        desc.append("Sources: " + ", ".join(ioc.sources))
    value = ioc.value if len(ioc.value) <= 200 else ioc.value[:197] + "..."
    ind = {
        "type": "indicator",
        "spec_version": "2.1",
        "id": sdo_id("indicator", (ioc.type or "").lower(), (ioc.value or "").strip().lower()),
        "created_by_ref": identity_id,
        "created": created,
        "modified": created,
        "name": f"{ioc.type}: {value}",
        "description": "\n".join(desc),
        "indicator_types": types,
        "pattern": pattern,
        "pattern_type": "stix",
        "pattern_version": "2.1",
        "valid_from": created,
        "confidence": CONFIDENCE.get((ioc.confidence or "medium").lower(), 50),
    }
    labels = sorted({src.split(":", 1)[0] for src in ioc.sources if src})
    if labels:
        ind["labels"] = labels
    return ind


def report_objects(report, include_whitelisted: bool = False, identity_id: Optional[str] = None) -> list[dict]:
    """STIX objects (without identity) describing one analysed sample."""
    created = stix_timestamp(report.meta.get("started") if isinstance(report.meta, dict) else None)
    identity_id = identity_id or sdo_id("identity", IDENTITY_NAME)
    malware, file_obj = _sample_objects(report, identity_id, created)
    objects: list[dict] = [malware]
    if file_obj:
        objects.append(file_obj)
    seen: set[str] = set()
    for ioc in sorted(report.iocs, key=lambda i: ((i.type or ""), (i.value or "").lower())):
        if ioc.whitelisted and not include_whitelisted:
            continue
        built = pattern_for(ioc.type, ioc.value)
        if not built:
            continue
        pattern, extra = built
        ind = _indicator(ioc, pattern, extra, identity_id, created, report.verdict, report.sample.name)
        if ind["id"] in seen:
            continue
        seen.add(ind["id"])
        objects.append(ind)
        objects.append({
            "type": "relationship",
            "spec_version": "2.1",
            "id": sdo_id("relationship", "indicates", ind["id"], malware["id"]),
            "created_by_ref": identity_id,
            "created": created,
            "modified": created,
            "relationship_type": "indicates",
            "source_ref": ind["id"],
            "target_ref": malware["id"],
        })
    return objects


def build_bundle(reports: Iterable, include_whitelisted: bool = False) -> dict:
    """Bundle for one or more reports (indicators shared by several samples appear once)."""
    reports = list(reports)
    starts = [stix_timestamp(r.meta.get("started")) for r in reports if isinstance(r.meta, dict)]
    created = min(starts) if starts else stix_timestamp(None)
    identity = identity_object(created)
    objects: list[dict] = [identity]
    index: dict[str, dict] = {}
    for report in reports:
        for obj in report_objects(report, include_whitelisted, identity["id"]):
            existing = index.get(obj["id"])
            if existing is not None:
                if obj["type"] == "indicator" and obj["description"] not in existing["description"]:
                    existing["description"] += "\n" + obj["description"]
                continue
            index[obj["id"]] = obj
            objects.append(obj)
    key = "|".join(sorted((r.sample.sha256 or r.sample.name or "") for r in reports))
    return {"type": "bundle", "id": sdo_id("bundle", key), "objects": objects}


def bundle_json(bundle: dict) -> str:
    return json.dumps(bundle, indent=2, ensure_ascii=False) + "\n"


def unsupported_types(report, include_whitelisted: bool = False) -> dict[str, int]:
    counts: dict[str, int] = {}
    for ioc in report.iocs:
        if ioc.whitelisted and not include_whitelisted:
            continue
        if pattern_for(ioc.type, ioc.value) is None:
            counts[ioc.type] = counts.get(ioc.type, 0) + 1
    return counts


def iter_patterns(bundle: dict) -> Iterable[str]:
    for obj in bundle.get("objects", []):
        if obj.get("type") == "indicator":
            yield obj.get("pattern", "")


def describe(obj: Any) -> str:  # pragma: no cover - debugging helper
    return json.dumps(obj, indent=2)
