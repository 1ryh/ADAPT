"""PE analysis with pefile: headers, sections, imports/exports, resources, anomalies and packers."""

from __future__ import annotations

import datetime
import hashlib
import os
import struct
import sys
import time
from array import array
from typing import Any, Optional

from adapt.core.plugin import PluginOption, PluginUnavailable, StaticAnalyzer
from adapt.plugins.static import _pe_tables as T
from adapt.plugins.static._static_common import PE_CATEGORIES, entropy, hex_spaced, pe_overlay_regions

try:  # optional dependency (listed in requirements)
    import pefile
    from pefile import ordlookup
except Exception:  # pragma: no cover - pefile missing
    pefile = None
    ordlookup = None

#: modules imported by kernel drivers
KERNEL_MODULES = {"ntoskrnl.exe", "hal.dll", "ndis.sys", "wdfldr.sys", "fltmgr.sys", "cng.sys", "ksecdd.sys",
                  "netio.sys", "tdi.sys", "clfs.sys", "wmilib.sys", "storport.sys", "classpnp.sys", "ks.sys",
                  "portcls.sys", "usbd.sys", "hidclass.sys", "videoprt.sys", "win32k.sys", "dxgkrnl.sys",
                  "ci.dll", "fwpkclnt.sys", "volmgrx.sys", "wpprecorder.sys"}
#: imports typical of a packer stub that resolves everything at run time
_STUB_IMPORTS = {"loadlibrarya", "loadlibraryw", "loadlibraryexa", "loadlibraryexw", "getprocaddress",
                 "virtualalloc", "virtualprotect", "virtualfree", "exitprocess", "getmodulehandlea",
                 "getmodulehandlew"}
_CN_OID = b"\x06\x03\x55\x04\x03"
_DOTNET_FLAGS = [(0x1, "ILONLY"), (0x2, "32BITREQUIRED"), (0x4, "IL_LIBRARY"), (0x8, "STRONGNAMESIGNED"),
                 (0x10, "NATIVE_ENTRYPOINT"), (0x10000, "TRACKDEBUGDATA"), (0x20000, "32BITPREFERRED")]


def _hex(value: int) -> str:
    return f"0x{int(value):X}"


def _dec(raw: Any, limit: int = 512) -> str:
    if raw is None:
        return ""
    if isinstance(raw, (bytes, bytearray)):
        raw = bytes(raw).split(b"\x00", 1)[0].decode("utf-8", "replace")
    return str(raw)[:limit]


def _section_name(raw: bytes) -> str:
    name = raw.rstrip(b"\x00").decode("latin-1")
    return "".join(ch if 32 <= ord(ch) < 127 else f"\\x{ord(ch):02x}" for ch in name)


def _iso(ts: int) -> str:
    try:
        return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return ""


def pe_checksum(data: bytes, checksum_offset: int) -> int:
    """PE optional header checksum (same algorithm as ``pefile.PE.generate_checksum``, much faster)."""
    length = len(data)
    buf = data if length % 2 == 0 else data + b"\x00"
    words = array("H")
    words.frombytes(buf)
    if sys.byteorder != "little":  # pragma: no cover
        words.byteswap()
    total = sum(words)
    idx = checksum_offset // 2
    if checksum_offset % 2 == 0 and idx + 1 < len(words):
        total -= words[idx] + words[idx + 1]
    else:  # pragma: no cover - unaligned field (never produced by linkers)
        total -= int.from_bytes(data[checksum_offset:checksum_offset + 4], "little") & 0xFFFF
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (total + length) & 0xFFFFFFFF


def certificate_common_names(blob: bytes, limit: int = 10) -> list[str]:
    """Subject/issuer common names found in a PKCS#7 blob (no verification)."""
    names: list[str] = []
    pos = 0
    while len(names) < limit:
        pos = blob.find(_CN_OID, pos)
        if pos < 0 or pos + 7 > len(blob):
            break
        tag = blob[pos + 5]
        length = blob[pos + 6]
        start = pos + 7
        if length == 0x81 and start < len(blob):
            length = blob[start]
            start += 1
        elif length & 0x80:
            pos += 5
            continue
        raw = blob[start:start + length]
        try:
            value = raw.decode("utf-16-be") if tag == 0x1E else raw.decode("utf-8")
        except UnicodeDecodeError:
            value = raw.decode("latin-1")
        value = value.strip()
        if value and value not in names and tag in (0x0C, 0x13, 0x14, 0x16, 0x1E):
            names.append(value)
        pos = start + max(length, 1)
    return names


class PEAnalyzer(StaticAnalyzer):
    name = "pe"
    title = "PE analysis"
    description = ("Portable Executable structure: headers, sections, imports/exports, resources, version info, "
                   "signature, Rich header, TLS callbacks, packer detection and anomalies (pefile).")
    order = 20
    version = "1.1"
    options = [
        PluginOption("max_imports", "int", 5000, "Max imported functions",
                     "Cap of imported functions listed in the report.", minimum=10, maximum=100000),
        PluginOption("max_exports", "int", 2000, "Max exports", "Cap of exported functions listed.",
                     minimum=10, maximum=100000),
        PluginOption("max_resources", "int", 500, "Max resources", "Cap of resources listed.", minimum=1,
                     maximum=100000),
        PluginOption("checksum_max_mb", "int", 64, "Checksum size limit (MB)",
                     "Skip the PE checksum calculation for larger files.", minimum=1, maximum=4096),
        PluginOption("high_entropy", "float", 7.2, "High entropy threshold",
                     "Section entropy above which a code section counts as packed/encrypted.", minimum=6.0,
                     maximum=8.0),
    ]

    def check_available(self, ctx=None) -> tuple[bool, str]:
        if pefile is None:
            return False, "the 'pefile' Python package is not installed"
        return True, ""

    def applies_to(self, ctx) -> bool:
        return ctx.sample.category in PE_CATEGORIES

    # ----------------------------------------------------------------- run
    def run(self, ctx) -> None:
        if pefile is None:
            raise PluginUnavailable("the 'pefile' Python package is not installed")
        path = ctx.sample_path
        data = ctx.file_data()
        try:
            file_size = os.path.getsize(path)
        except OSError:
            file_size = len(data)
        try:
            pe = pefile.PE(data=data, fast_load=True)
        except pefile.PEFormatError as exc:
            raise RuntimeError(f"not a valid PE file: {exc}") from exc
        for name in ("IMAGE_DIRECTORY_ENTRY_IMPORT", "IMAGE_DIRECTORY_ENTRY_EXPORT", "IMAGE_DIRECTORY_ENTRY_RESOURCE",
                     "IMAGE_DIRECTORY_ENTRY_DEBUG", "IMAGE_DIRECTORY_ENTRY_TLS", "IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"):
            if ctx.cancelled:
                return
            try:  # one directory at a time: a broken resource tree must not lose the imports
                pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY[name]])
            except Exception as exc:  # malformed directory
                self.log.debug("cannot parse %s: %s", name, exc)
        ctx.shared["pe"] = pe

        fh = pe.FILE_HEADER
        oh = pe.OPTIONAL_HEADER
        is64 = oh.Magic == 0x20B
        subsystem_id = int(oh.Subsystem)
        image_base = int(oh.ImageBase)
        ep = int(oh.AddressOfEntryPoint)
        dirs = oh.DATA_DIRECTORY
        clr_dir = dirs[14] if len(dirs) > 14 else None
        is_dotnet = bool(clr_dir is not None and clr_dir.VirtualAddress and clr_dir.Size)
        machine = pefile.MACHINE_TYPE.get(fh.Machine, _hex(fh.Machine))
        if isinstance(machine, str):
            machine = machine.replace("IMAGE_FILE_MACHINE_", "")

        info: dict[str, Any] = {
            "machine": machine,
            "is_64bit": is64,
            "is_dll": bool(fh.Characteristics & 0x2000),
            "is_driver": False,
            "is_dotnet": is_dotnet,
            "subsystem": T.SUBSYSTEMS.get(subsystem_id, f"unknown ({subsystem_id})"),
            "compile_timestamp": _iso(fh.TimeDateStamp) if fh.TimeDateStamp else "",
            "entry_point": _hex(ep),
            "entry_section": "",
            "image_base": _hex(image_base),
        }
        anomalies: list[str] = []
        packers: list[str] = []

        # ------------------------------------------------------- imports
        imports, delay_imports, import_count, truncated = self._imports(pe)
        imports_lower = {dll: [f.lower() for f in funcs] for dll, funcs in imports.items()}
        is_driver = ctx.sample.category == "pe_driver" or (
            subsystem_id == 1 and any(dll in KERNEL_MODULES for dll in imports)) or bool(oh.DllCharacteristics & 0x2000)
        info["is_driver"] = bool(is_driver)

        # ------------------------------------------------------- debug / timestamps
        pdb_path, pdb_guid, pdb_age, reproducible = self._debug_info(pe)

        # ------------------------------------------------------- checksum
        declared = int(oh.CheckSum)
        actual: Optional[int] = None
        limit = int(self.opt("checksum_max_mb", 64) or 64) * 1024 * 1024
        if file_size == len(data) and file_size <= limit:
            try:
                actual = pe_checksum(data, oh.get_file_offset() + 0x40)
            except Exception as exc:  # pragma: no cover - defensive
                self.log.debug("checksum failed: %s", exc)
        info["checksum"] = {"declared": _hex(declared), "actual": _hex(actual) if actual is not None else "",
                            "valid": (declared == actual) if (declared and actual is not None) else None}
        if declared and actual is not None and declared != actual:
            anomalies.append(f"checksum_mismatch: declared {_hex(declared)}, actual {_hex(actual)}")

        # ------------------------------------------------------- sections
        high = float(self.opt("high_entropy", 7.2) or 7.2)
        sections, ep_section, first_code = self._sections(pe, data, ep, high, packers, anomalies)
        info["sections"] = sections
        info["entry_section"] = ep_section["name"] if ep_section else ""

        ts = int(fh.TimeDateStamp)
        if not reproducible:
            if ts == 0:
                anomalies.append("zero_timestamp: compile timestamp is 0")
            elif ts > time.time() + 86400:
                anomalies.append(f"future_timestamp: {_iso(ts) or ts}")
            elif ts < 788918400:  # 1995-01-01 (e.g. Delphi's 1992 constant)
                anomalies.append(f"ancient_timestamp: {_iso(ts) or ts}")

        # entry point checks
        if ep == 0:
            if not info["is_dll"]:
                anomalies.append("ep_zero: executable without an entry point")
        elif ep_section is None:
            anomalies.append(f"ep_outside_sections: entry point {_hex(ep)} is not inside any section")
        else:
            if not ep_section["_exec"]:
                anomalies.append(f"ep_in_non_executable_section: {ep_section['name']}")
            if not is_driver:
                if first_code is not None and ep_section["index"] != first_code["index"]:
                    anomalies.append(f"ep_not_in_first_code_section: {ep_section['name']} "
                                     f"(first code section {first_code['name']})")
                if len(sections) > 1 and ep_section["index"] == len(sections) - 1:
                    anomalies.append(f"ep_in_last_section: {ep_section['name']}")
            if ep_section["entropy"] > high:
                packers.append(f"generic (high-entropy entry section {ep_section['name']})")
        for s in sections:
            s.pop("_exec", None)
            s.pop("index", None)

        # ------------------------------------------------------- imports summary
        info["imports"] = imports
        info["import_count"] = import_count
        info["suspicious_imports"] = self._suspicious_imports(imports)
        exports, dll_name, export_total = self._exports(pe)
        info["exports"] = exports
        info["dll_name"] = dll_name
        ctx.shared["pe_exports"] = [e["name"] for e in exports if e.get("name")]
        ctx.shared["pe_imports"] = imports

        resources = self._resources(pe, data, anomalies)
        info["resources"] = resources
        info["version_info"] = self._version_info(pe)
        info["signature"] = self._signature(pe, data, file_size)
        info["rich_header"] = self._rich_header(pe)
        tls_callbacks = self._tls_callbacks(pe, image_base, is64)
        info["tls_callbacks"] = tls_callbacks

        # import based anomalies / packer heuristics
        has_resources = bool(resources)
        if import_count == 0:
            if not (info["is_dll"] and (exports or has_resources)) and not is_dotnet:
                anomalies.append("no_imports: the import table is empty")
        elif import_count <= 5 and not is_dotnet and not is_driver:
            anomalies.append(f"few_imports: only {import_count} imported function(s)")
        all_funcs = {f for funcs in imports_lower.values() for f in funcs}
        exec_entropies = [s["entropy"] for s in sections if "EXECUTE" in s["flags"] or "CODE" in s["flags"]]
        if not is_dotnet and import_count and import_count <= 12 and exec_entropies and max(exec_entropies) > 7.0:
            packers.append("generic (high-entropy code, few imports)")
        elif not is_dotnet and all_funcs and all_funcs <= _STUB_IMPORTS and {"getprocaddress"} & all_funcs:
            packers.append("generic (loader stub imports only)")
        if tls_callbacks:
            anomalies.append(f"tls_callbacks: {len(tls_callbacks)} callback(s)")

        # overlay (data after the last section, signature excluded)
        try:
            layout = [(s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
            sec_dir = dirs[4] if len(dirs) > 4 else None
            ov = pe_overlay_regions(layout, int(oh.SizeOfHeaders),
                                    int(sec_dir.VirtualAddress) if sec_dir is not None else 0,
                                    int(sec_dir.Size) if sec_dir is not None else 0, file_size,
                                    int(oh.FileAlignment))
            if ov["size"]:
                ov_data = b"".join(data[s:e] for s, e in ov["regions"])[:16 * 1024 * 1024]
                anomalies.append(f"overlay: {ov['size']} bytes at {_hex(ov['offset'])} "
                                 f"(entropy {entropy(ov_data):.2f})")
        except Exception as exc:  # pragma: no cover - defensive
            self.log.debug("overlay check failed: %s", exc)

        if len(sections) > 20 and not is_driver and subsystem_id != 1:
            anomalies.append(f"many_sections: {len(sections)} sections")

        # packers: UPX magic, .NET obfuscators
        head = data[:0x1000]
        if b"UPX!" in head or b"$Info: This file is packed with the UPX" in data[:0x10000]:
            packers.append("UPX")
        dotnet = self._dotnet(pe, data) if is_dotnet else {}
        if is_dotnet:
            for marker, label in T.DOTNET_OBFUSCATORS.items():
                if marker in data:
                    packers.append(label)
        info["packers"] = list(dict.fromkeys(packers))
        info["anomalies"] = anomalies
        info["imphash"] = ""
        try:
            info["imphash"] = pe.get_imphash() or ""
        except Exception as exc:  # pragma: no cover - defensive
            self.log.debug("imphash failed: %s", exc)
        info["pdb_path"] = pdb_path

        # ------------------------------------------------------- extras
        bundlers = []
        for s in sections:
            label = T.BUNDLER_SECTIONS.get(s["name"].lower())
            if label:
                bundlers.append(label)
        for marker, label in T.BUNDLER_MARKERS:
            if marker in data:
                bundlers.append(label)
        hints = []
        for marker, label in T.COMPILER_MARKERS:
            if marker in data:
                hints.append(label)
        names = [s["name"] for s in sections]
        if {"CODE", "DATA", "BSS"} <= set(names) or ".itext" in names:
            hints.append("Delphi")
        if is_dotnet:
            hints.append(".NET (CLR header)")
        if info["rich_header"]:
            hints.append("Microsoft linker (Rich header)")
        if ep_section is not None:
            try:
                info["entry_point_offset"] = _hex(pe.get_offset_from_rva(ep))
                info["ep_bytes"] = hex_spaced(pe.get_data(ep, 32), 32)
            except Exception:
                info["entry_point_offset"] = ""
                info["ep_bytes"] = ""
        info.update({
            "subsystem_id": subsystem_id,
            "compile_timestamp_raw": ts,
            "reproducible_build": reproducible,
            "linker_version": f"{oh.MajorLinkerVersion}.{oh.MinorLinkerVersion}",
            "os_version": f"{oh.MajorOperatingSystemVersion}.{oh.MinorOperatingSystemVersion}",
            "size_of_image": int(oh.SizeOfImage),
            "dll_characteristics": [label for flag, label in T.DLL_CHARACTERISTICS if oh.DllCharacteristics & flag],
            "export_count": export_total,
            "imports_truncated": truncated,
            "delay_imports": delay_imports,
            "pdb_guid": pdb_guid,
            "pdb_age": pdb_age,
            "bundlers": list(dict.fromkeys(bundlers)),
            "compiler_hints": list(dict.fromkeys(hints)),
            "dotnet": dotnet,
            "parser_warnings": [str(w)[:300] for w in (pe.get_warnings() or [])[:20]],
        })
        ctx.report.static["pe"] = info

        if info["imphash"]:
            hashes = ctx.report.static.get("hashes")
            if not isinstance(hashes, dict):
                hashes = {}
                ctx.report.static["hashes"] = hashes
            hashes["imphash"] = info["imphash"]
        if pdb_path:
            ctx.report.add_ioc("pdb_path", pdb_path, "static:pe", context="CodeView debug directory",
                               confidence="medium")

    # ------------------------------------------------------------ helpers
    def _imports(self, pe) -> tuple[dict[str, list[str]], dict[str, list[str]], int, bool]:
        cap = int(self.opt("max_imports", 5000) or 5000)
        imports: dict[str, list[str]] = {}
        delay: dict[str, list[str]] = {}
        count = 0
        listed = 0
        truncated = False
        for attr, target in (("DIRECTORY_ENTRY_IMPORT", imports), ("DIRECTORY_ENTRY_DELAY_IMPORT", delay)):
            for entry in getattr(pe, attr, None) or []:
                try:
                    raw_dll = entry.dll or b""
                    dll = _dec(raw_dll, 256).lower()
                    funcs = target.setdefault(dll, [])
                    merged = imports.setdefault(dll, []) if target is delay else None
                    for imp in entry.imports:
                        if imp.name:
                            fname = _dec(imp.name, 256)
                        elif imp.ordinal is not None:
                            try:
                                fname = ordlookup.ordLookup(raw_dll.lower(), imp.ordinal, make_name=True)
                                fname = _dec(fname, 256)
                            except Exception:
                                fname = f"ord{imp.ordinal}"
                        else:
                            continue
                        count += 1
                        if listed >= cap:
                            truncated = True
                            continue
                        if fname not in funcs:
                            funcs.append(fname)
                            listed += 1
                        if merged is not None and fname not in merged:
                            merged.append(fname)
                except Exception as exc:  # malformed descriptor
                    self.log.debug("bad import descriptor: %s", exc)
        return imports, delay, count, truncated

    @staticmethod
    def _suspicious_imports(imports: dict[str, list[str]]) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for funcs in imports.values():
            for func in funcs:
                for cat in T.api_categories(func):
                    bucket = out.setdefault(cat, [])
                    if func not in bucket:
                        bucket.append(func)
        return {cat: sorted(funcs) for cat, funcs in sorted(out.items())}

    def _exports(self, pe) -> tuple[list[dict[str, Any]], str, int]:
        exp = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
        if exp is None:
            return [], "", 0
        cap = int(self.opt("max_exports", 2000) or 2000)
        out: list[dict[str, Any]] = []
        symbols = getattr(exp, "symbols", None) or []
        for sym in symbols[:cap]:
            try:
                item = {"name": _dec(sym.name, 256), "ordinal": int(sym.ordinal or 0), "address": _hex(sym.address or 0)}
                if sym.forwarder:
                    item["forwarder"] = _dec(sym.forwarder, 256)
                out.append(item)
            except Exception:
                continue
        try:
            dll_name = _dec(exp.name, 256)
        except Exception:
            dll_name = ""
        return out, dll_name, len(symbols)

    def _sections(self, pe, data: bytes, ep: int, high: float, packers: list[str], anomalies: list[str]):
        sections: list[dict[str, Any]] = []
        ep_section = None
        first_code = None
        unusual: list[str] = []
        for index, sec in enumerate(pe.sections[:96]):
            try:
                name = _section_name(sec.Name)
                chars = int(sec.Characteristics)
                flags = [label for flag, label in T.SECTION_FLAGS if chars & flag]
                raw_ptr, raw_size = int(sec.PointerToRawData), int(sec.SizeOfRawData)
                vsize, va = int(sec.Misc_VirtualSize), int(sec.VirtualAddress)
                blob = data[raw_ptr:raw_ptr + raw_size] if raw_size else b""
                ent = entropy(blob)
                is_exec = bool(chars & 0x20000000) or bool(chars & 0x20)
                reasons: list[str] = []
                packer = T.PACKER_SECTIONS.get(name.lower())
                if packer:
                    packers.append(packer)
                    reasons.append(f"packer section name ({packer})")
                elif not T.is_known_section(name):
                    unusual.append(name)
                    reasons.append("unusual section name")
                if chars & 0x20000000 and chars & 0x80000000:
                    reasons.append("writable and executable")
                    anomalies.append(f"wx_section: {name} is writable and executable")
                if raw_size == 0 and vsize >= 0x10000 and (is_exec or not chars & 0x80):
                    reasons.append(f"no raw data but virtual size {vsize}")
                    anomalies.append(f"virtual_only_section: {name} (virtual size {vsize}, raw size 0)")
                if is_exec and ent > high:
                    reasons.append(f"high entropy code ({ent:.2f})")
                elif ent > 7.6 and raw_size > 1024 and name.lower() not in (".rsrc",):
                    reasons.append(f"high entropy ({ent:.2f})")
                item = {
                    "name": name, "virtual_address": _hex(va), "virtual_size": vsize, "raw_size": raw_size,
                    "entropy": ent, "characteristics": f"0x{chars:08X}", "flags": flags,
                    "suspicious": bool(reasons), "reasons": reasons, "raw_address": _hex(raw_ptr),
                    "_exec": is_exec, "index": index,
                }
                sections.append(item)
                if first_code is None and is_exec:
                    first_code = item
                if ep_section is None and ep and sec.contains_rva(ep):
                    ep_section = item
            except Exception as exc:  # pragma: no cover - malformed header
                self.log.debug("bad section %d: %s", index, exc)
        if unusual:
            anomalies.append("unusual_section_name: " + ", ".join(repr(n) for n in unusual[:10]))
        return sections, ep_section, first_code

    @staticmethod
    def _debug_info(pe) -> tuple[str, str, int, bool]:
        pdb_path, guid, age, reproducible = "", "", 0, False
        for dbg in getattr(pe, "DIRECTORY_ENTRY_DEBUG", None) or []:
            try:
                dtype = int(dbg.struct.Type)
                if dtype == 16:
                    reproducible = True
                entry = getattr(dbg, "entry", None)
                if dtype == 2 and entry is not None and not pdb_path:
                    pdb_path = _dec(getattr(entry, "PdbFileName", b""), 1024).strip()
                    if hasattr(entry, "Signature_Data1"):
                        d4 = bytes(entry.Signature_Data4)
                        guid = (f"{entry.Signature_Data1:08X}-{entry.Signature_Data2:04X}-"
                                f"{entry.Signature_Data3:04X}-{d4[:2].hex().upper()}-{d4[2:].hex().upper()}")
                    age = int(getattr(entry, "Age", 0) or 0)
            except Exception:
                continue
        return pdb_path, guid, age, reproducible

    def _resources(self, pe, data: bytes, anomalies: list[str]) -> list[dict[str, Any]]:
        root = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
        if root is None:
            return []
        cap = int(self.opt("max_resources", 500) or 500)
        out: list[dict[str, Any]] = []
        flagged = 0
        for rtype in root.entries:
            if not hasattr(rtype, "directory"):
                continue
            if rtype.name is not None:
                tname = str(rtype.name)
            else:
                rid = int(rtype.struct.Id)
                tname = pefile.RESOURCE_TYPE.get(rid) or T.RESOURCE_TYPES.get(rid) or str(rid)
            for rname in rtype.directory.entries:
                nname = str(rname.name) if rname.name is not None else str(rname.struct.Id)
                if not hasattr(rname, "directory"):
                    continue
                for rlang in rname.directory.entries:
                    if len(out) >= cap:
                        return out
                    if not hasattr(rlang, "data"):
                        continue
                    try:
                        lang, sub = int(rlang.data.lang), int(rlang.data.sublang)
                        size = int(rlang.data.struct.Size)
                        offset = pe.get_offset_from_rva(rlang.data.struct.OffsetToData)
                        blob = data[offset:offset + size] if offset is not None else b""
                        embedded = False
                        if blob[:2] == b"MZ" and len(blob) >= 0x40:
                            lfanew = struct.unpack_from("<I", blob, 0x3C)[0]
                            embedded = blob[lfanew:lfanew + 4] == b"PE\x00\x00"
                        ent = entropy(blob)
                        item = {
                            "type": tname, "name": nname,
                            "language": pefile.LANG.get(lang, str(lang)),
                            "sublanguage": pefile.get_sublang_name_for_lang(lang, sub),
                            "size": size, "entropy": ent,
                            "sha256": hashlib.sha256(blob).hexdigest() if blob else "",
                            "embedded_pe": embedded, "offset": _hex(offset or 0),
                        }
                        out.append(item)
                        if flagged < 10:
                            if embedded:
                                anomalies.append(f"embedded_pe_resource: {tname}/{nname} ({size} bytes)")
                                flagged += 1
                            elif size > 4096 and ent > 7.5 and (tname == "RT_RCDATA" or not tname.startswith("RT_")):
                                anomalies.append(f"high_entropy_resource: {tname}/{nname} ({size} bytes, "
                                                 f"entropy {ent:.2f})")
                                flagged += 1
                    except Exception as exc:
                        self.log.debug("bad resource entry: %s", exc)
        return out

    @staticmethod
    def _version_info(pe) -> dict[str, str]:
        out: dict[str, str] = {}
        try:
            for group in getattr(pe, "FileInfo", None) or []:
                items = group if isinstance(group, list) else [group]
                for fi in items:
                    if getattr(fi, "Key", b"") not in (b"StringFileInfo", "StringFileInfo"):
                        continue
                    for table in getattr(fi, "StringTable", []) or []:
                        for key, value in (getattr(table, "entries", {}) or {}).items():
                            k = _dec(key, 128)
                            if k and len(out) < 64:
                                out[k] = _dec(value, 512)
            fixed = getattr(pe, "VS_FIXEDFILEINFO", None)
            if fixed:
                ffi = fixed[0] if isinstance(fixed, list) else fixed
                out["FixedFileVersion"] = (f"{ffi.FileVersionMS >> 16}.{ffi.FileVersionMS & 0xFFFF}."
                                           f"{ffi.FileVersionLS >> 16}.{ffi.FileVersionLS & 0xFFFF}")
                out["FixedProductVersion"] = (f"{ffi.ProductVersionMS >> 16}.{ffi.ProductVersionMS & 0xFFFF}."
                                              f"{ffi.ProductVersionLS >> 16}.{ffi.ProductVersionLS & 0xFFFF}")
        except Exception:  # pragma: no cover - malformed version resource
            pass
        return out

    @staticmethod
    def _signature(pe, data: bytes, file_size: int) -> dict[str, Any]:
        dirs = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        sec = dirs[4] if len(dirs) > 4 else None
        offset = int(sec.VirtualAddress) if sec is not None else 0
        size = int(sec.Size) if sec is not None else 0
        present = bool(offset and size and offset < file_size)
        result: dict[str, Any] = {"present": present, "size": size if present else 0,
                                  "offset": _hex(offset) if present else ""}
        if present:
            blob = data[offset + 8:offset + size]
            result["common_names"] = certificate_common_names(blob) if blob else []
            result["verified"] = None  # Authenticode verification is not performed
        return result

    @staticmethod
    def _rich_header(pe) -> dict[str, Any]:
        try:
            rich = pe.parse_rich_header()
        except Exception:
            rich = None
        if not rich:
            return {}
        values = rich.get("values") or []
        entries = [{"product_id": values[i] >> 16, "build": values[i] & 0xFFFF, "count": values[i + 1]}
                   for i in range(0, len(values) - 1, 2)]
        clear = rich.get("clear_data") or b""
        key = rich.get("key") or b""
        return {"checksum": _hex(rich.get("checksum", 0) or 0),
                "key": key.hex() if isinstance(key, (bytes, bytearray)) else str(key),
                "entries": entries[:64], "hash": hashlib.md5(clear).hexdigest() if clear else ""}

    @staticmethod
    def _tls_callbacks(pe, image_base: int, is64: bool) -> list[str]:
        tls = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
        if tls is None:
            return []
        out: list[str] = []
        try:
            va = int(tls.struct.AddressOfCallBacks)
            if not va:
                return []
            rva = va - image_base
            psize = 8 if is64 else 4
            for i in range(32):
                raw = pe.get_data(rva + i * psize, psize)
                if len(raw) < psize:
                    break
                value = int.from_bytes(raw, "little")
                if not value:
                    break
                out.append(_hex(value))
        except Exception:
            pass
        return out

    @staticmethod
    def _dotnet(pe, data: bytes) -> dict[str, Any]:
        out: dict[str, Any] = {}
        try:
            clr = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
            off = pe.get_offset_from_rva(clr.VirtualAddress)
            hdr = data[off:off + 72]
            if len(hdr) < 24:
                return out
            major, minor = struct.unpack_from("<HH", hdr, 4)
            md_rva, md_size, flags, ep_token = struct.unpack_from("<IIII", hdr, 8)
            out.update({
                "runtime_version": f"{major}.{minor}",
                "flags": [label for flag, label in _DOTNET_FLAGS if flags & flag],
                "il_only": bool(flags & 0x1),
                "strong_name_signed": bool(flags & 0x8),
                "entry_point_token": f"0x{ep_token:08X}",
            })
            md_off = pe.get_offset_from_rva(md_rva)
            md = data[md_off:md_off + min(md_size, 4096)]
            if md[:4] == b"BSJB":
                vlen = struct.unpack_from("<I", md, 12)[0]
                out["metadata_version"] = md[16:16 + vlen].split(b"\x00", 1)[0].decode("ascii", "replace")
                pos = 16 + vlen
                nstreams = struct.unpack_from("<H", md, pos + 2)[0]
                pos += 4
                streams = []
                for _ in range(min(nstreams, 16)):
                    s_off, s_size = struct.unpack_from("<II", md, pos)
                    end = md.index(b"\x00", pos + 8)
                    sname = md[pos + 8:end].decode("ascii", "replace")
                    streams.append({"name": sname, "size": s_size})
                    pos = (end + 4) & ~3
                out["streams"] = streams
        except Exception:
            pass
        return out
