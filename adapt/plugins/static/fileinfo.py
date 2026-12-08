"""General file information: type, entropy, extension tricks and PE overlay."""

from __future__ import annotations

import math
import os
import re
from collections import Counter
from typing import Any

from adapt.core import filetypes
from adapt.core.models import Finding
from adapt.core.plugin import PluginOption, StaticAnalyzer
from adapt.plugins.static._static_common import (PE_CATEGORIES, parse_pe_layout, pe_overlay_regions,
                                                  read_regions)

#: extensions that legitimately carry PE content
PE_EXTENSIONS = {
    ".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx", ".com", ".drv", ".efi", ".mui", ".ax", ".pyd", ".node",
    ".winmd", ".tlb", ".acm", ".tsp", ".ime", ".rll", ".flt", ".mun", ".spl", ".iec", ".tmp",
}
#: extensions a victim would expect to be harmless documents / media
DECOY_EXTENSIONS = {
    "pdf", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "rtf", "txt", "csv", "odt", "ods", "jpg",
    "jpeg", "png", "gif", "bmp", "tif", "tiff", "mp3", "mp4", "avi", "mov", "wav", "wmv", "mkv", "htm", "html",
    "zip", "rar", "7z", "iso", "eml", "msg", "xml", "json", "log",
}
#: extensions that run code when opened
EXECUTABLE_EXTENSIONS = {
    "exe", "scr", "com", "pif", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "ps1", "lnk",
    "msi", "jar", "cpl", "dll", "reg", "chm", "url", "iso", "img", "vhd", "vhdx", "appx", "msix", "one",
}
_DOUBLE_EXT_RE = re.compile(r"\.([a-z0-9]{1,5})[\s_.]*\.([a-z0-9]{1,5})$", re.IGNORECASE)

#: bidirectional control characters used to disguise file names
BIDI_CONTROLS = {
    "\u202e": "RLO (right-to-left override)",
    "\u202d": "LRO (left-to-right override)",
    "\u202b": "RLE (right-to-left embedding)",
    "\u202a": "LRE (left-to-right embedding)",
    "\u2067": "RLI (right-to-left isolate)",
    "\u2066": "LRI (left-to-right isolate)",
    "\u2068": "FSI (first strong isolate)",
    "\u200f": "RLM (right-to-left mark)",
}


def _entropy_from_counts(counts: Counter, total: int) -> float:
    if not total:
        return 0.0
    return -sum((c / total) * math.log2(c / total) for c in counts.values() if c)


def rtlo_display_name(name: str) -> str:
    """Approximate how Explorer renders a name containing a right-to-left override."""
    idx = name.find("\u202e")
    if idx < 0:
        return name
    head, tail = name[:idx], name[idx + 1:]
    end = tail.find("\u202c")  # PDF terminates the override
    if end >= 0:
        rendered = tail[:end][::-1] + tail[end + 1:]
    else:
        rendered = tail[::-1]
    clean = "".join(ch for ch in head + rendered if ch not in BIDI_CONTROLS and ch != "\u202c")
    return clean


class FileInfoAnalyzer(StaticAnalyzer):
    name = "fileinfo"
    title = "File information"
    description = ("File type, size, entropy (with a per-chunk profile), extension mismatches, double extensions, "
                   "RTLO tricks and the PE overlay.")
    order = 15
    version = "1.1"
    options = [
        PluginOption("entropy_chunks", "int", 64, "Entropy profile chunks",
                     "Number of chunks of the per-chunk entropy profile.", minimum=1, maximum=64),
        PluginOption("max_entropy_mb", "int", 512, "Entropy read limit (MB)",
                     "Only the first N MB are read for the entropy calculation.", minimum=1, maximum=65536),
        PluginOption("findings", "bool", True, "Report deception findings",
                     "Add findings for right-to-left-override names and double extensions."),
    ]

    # ----------------------------------------------------------------- run
    def run(self, ctx) -> None:
        path = ctx.sample_path
        sample = ctx.sample
        try:
            size = os.path.getsize(path)
        except OSError as exc:
            raise RuntimeError(f"cannot stat sample: {exc}") from exc

        head = ctx.shared.get("file_head")
        if not isinstance(head, (bytes, bytearray)):
            try:
                with open(path, "rb") as fh:
                    head = fh.read(65536)
            except OSError:
                head = b""
            ctx.shared.setdefault("file_head", head)
        ftype = ctx.shared.get("filetype")
        if ftype is None:
            ftype = filetypes.identify(path, head)
            ctx.shared["filetype"] = ftype

        ent, profile, truncated = self._entropy(ctx, path, size)
        name = sample.name or os.path.basename(path)
        extension = (sample.extension or os.path.splitext(path)[1]).lower()

        info: dict[str, Any] = {
            "size": size,
            "entropy": ent,
            "file_type": ftype.description,
            "category": ftype.category,
            "mime": ftype.mime,
            "extension": extension,
            "extension_mismatch": False,
            "is_64bit": bool(ftype.is_64bit),
            "is_dotnet": bool(ftype.is_dotnet),
            "magic_hex": bytes(head[:16]).hex(),
            "overlay": {"offset": 0, "size": 0, "entropy": 0.0},
        }

        # ------------------------------------------------ extension checks
        reasons: list[str] = []
        category = ftype.category
        if category in PE_CATEGORIES:
            if extension and extension not in PE_EXTENSIONS:
                reasons.append(f"PE content with '{extension}' extension")
        else:
            if extension in PE_EXTENSIONS and extension not in (".com", ".tmp") and size:
                reasons.append(f"non-PE content ({ftype.description}) with '{extension}' extension")
            elif ftype.extension_mismatch and extension:
                reasons.append(f"{ftype.description} content with '{extension}' extension")

        bidi = [label for ch, label in BIDI_CONTROLS.items() if ch in name]
        rtlo = "\u202e" in name
        display_name = rtlo_display_name(name) if rtlo else name
        deceptive_extension = ""
        if rtlo:
            deceptive_extension = os.path.splitext(display_name)[1].lower()
            reasons.append(f"right-to-left override in file name (displayed as '{display_name}')")
        elif bidi:
            reasons.append("bidirectional control characters in file name: " + ", ".join(bidi))

        double_extension = ""
        clean_name = "".join(ch for ch in name if ch not in BIDI_CONTROLS and ch != "\u202c")
        m = _DOUBLE_EXT_RE.search(clean_name)
        if m and m.group(1).lower() in DECOY_EXTENSIONS and m.group(2).lower() in EXECUTABLE_EXTENSIONS:
            double_extension = f".{m.group(1)}.{m.group(2)}".lower()
            padded = bool(re.search(r"\s{3,}\.", clean_name))
            reasons.append(f"double extension '{double_extension}'" + (" padded with spaces" if padded else ""))
            if not deceptive_extension:
                deceptive_extension = "." + m.group(1).lower()

        info["extension_mismatch"] = bool(reasons)
        info["extension_mismatch_reasons"] = reasons
        info["double_extension"] = double_extension
        info["rtlo"] = rtlo
        info["bidi_controls"] = bidi
        info["display_name"] = display_name
        info["deceptive_extension"] = deceptive_extension

        # ------------------------------------------------------- overlay
        layout = parse_pe_layout(bytes(head)) if bytes(head[:2]) == b"MZ" else None
        if layout:
            ov = pe_overlay_regions(layout["sections"], layout["size_of_headers"], layout["cert_offset"],
                                    layout["cert_size"], size, layout["file_alignment"])
            ov_entropy = 0.0
            if ov["size"]:
                data = read_regions(path, ov["regions"], 16 * 1024 * 1024)
                counts = Counter(data)
                ov_entropy = round(_entropy_from_counts(counts, len(data)), 4)
            info["overlay"] = {
                "offset": ov["offset"],
                "size": ov["size"],
                "entropy": ov_entropy,
                "signature_excluded": ov["signature_excluded"],
                "after_signature": ov["after_signature"],
            }
            if ov["size"]:
                info["overlay"]["kind"] = self._overlay_kind(path, ov["offset"])

        info["entropy_profile"] = profile
        info["entropy_truncated"] = truncated
        ctx.report.static["fileinfo"] = info

        if self.opt("findings", True):
            self._findings(ctx, name, display_name, rtlo, double_extension, bool(bidi))

    # ------------------------------------------------------------ helpers
    def _entropy(self, ctx, path: str, size: int) -> tuple[float, list[float], bool]:
        limit = int(self.opt("max_entropy_mb", 512) or 512) * 1024 * 1024
        nchunks = max(1, min(64, int(self.opt("entropy_chunks", 64) or 64)))
        readable = min(size, limit)
        truncated = size > limit
        if readable <= 0:
            return 0.0, [], truncated
        chunk_size = max(256, -(-readable // nchunks))
        total = Counter()
        profile: list[float] = []
        read = 0
        try:
            with open(path, "rb") as fh:
                while read < readable:
                    if ctx.cancelled:
                        break
                    want = min(chunk_size, readable - read)
                    block = fh.read(want)
                    if not block:
                        break
                    read += len(block)
                    counts = Counter(block)
                    total.update(counts)
                    profile.append(round(_entropy_from_counts(counts, len(block)), 3))
        except OSError:
            return 0.0, [], truncated
        return round(_entropy_from_counts(total, read), 4), profile, truncated

    @staticmethod
    def _overlay_kind(path: str, offset: int) -> str:
        try:
            with open(path, "rb") as fh:
                fh.seek(offset)
                head = fh.read(64)
        except OSError:
            return ""
        signatures = [
            (b"MZ", "PE executable"), (b"PK\x03\x04", "ZIP archive"), (b"Rar!", "RAR archive"),
            (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"), (b"\x1f\x8b", "GZIP data"), (b"MSCF", "CAB archive"),
            (b"\xd0\xcf\x11\xe0", "OLE container"), (b"%PDF", "PDF document"), (b"BZh", "BZIP2 data"),
            (b"\xef\xbe\xad\xdeNullsoftInst", "NSIS data"), (b"\x00" * 16, "zero padding"),
        ]
        for magic, label in signatures:
            if head.startswith(magic):
                return label
        if b"Nullsoft" in head or b"NullsoftInst" in head:
            return "NSIS data"
        if b"Inno Setup" in head or head.startswith(b"zlb\x1a") or head.startswith(b"idska32"):
            return "Inno Setup data"
        if head.startswith(b"MEI\x0c\x0b\x0a\x0b\x0e"):
            return "PyInstaller archive"
        return "data"

    @staticmethod
    def _findings(ctx, name: str, display_name: str, rtlo: bool, double_extension: str, bidi: bool) -> None:
        if rtlo:
            ctx.report.add_finding(Finding(
                id="STATIC-fileinfo-rtlo",
                name="File name uses a right-to-left override",
                description="The file name contains the Unicode RLO character, which makes Explorer display "
                            "a fake extension.",
                severity=8, category="defense_evasion", mitre=["T1036.002"],
                evidence=[f"name: {name!r}", f"displayed as: {display_name}"], source="fileinfo"))
        elif bidi:
            ctx.report.add_finding(Finding(
                id="STATIC-fileinfo-bidi",
                name="File name contains bidirectional control characters",
                description="Bidirectional Unicode control characters can disguise the real extension.",
                severity=5, category="defense_evasion", mitre=["T1036.002"],
                evidence=[f"name: {name!r}"], source="fileinfo"))
        if double_extension:
            ctx.report.add_finding(Finding(
                id="STATIC-fileinfo-double_extension",
                name="Double file extension",
                description="The file name pretends to be a document but ends with an executable extension.",
                severity=6, category="defense_evasion", mitre=["T1036.007"],
                evidence=[f"name: {name}", f"extensions: {double_extension}"], source="fileinfo"))
