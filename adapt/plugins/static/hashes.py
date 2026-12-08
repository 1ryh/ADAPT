"""File hashes: MD5, SHA-1, SHA-256, SHA-512, CRC32 and ssdeep."""

from __future__ import annotations

import os

from adapt.core.plugin import PluginOption, StaticAnalyzer
from adapt.core.utils import hash_file

HASH_ALGORITHMS = ("md5", "sha1", "sha256", "sha512", "crc32")


def ssdeep_file(path: str, size: int) -> str:
    """ssdeep fuzzy hash via the pure-Python ``ppdeep`` package ("" on any error)."""
    try:
        import ppdeep
    except Exception:
        return ""
    try:
        with open(path, "rb") as fh:  # ppdeep.hash_from_file does not close its handle
            return str(ppdeep._spamsum(fh, size))
    except Exception:
        try:
            return str(ppdeep.hash_from_file(path))
        except Exception:
            return ""


class HashesAnalyzer(StaticAnalyzer):
    name = "hashes"
    title = "File hashes"
    description = "MD5, SHA-1, SHA-256, SHA-512, CRC32 and the ssdeep fuzzy hash of the whole sample."
    order = 10
    version = "1.1"
    options = [
        PluginOption("ssdeep", "bool", True, "Compute ssdeep",
                     "Compute the ssdeep fuzzy hash (pure Python, roughly 0.5 s per MB)."),
        PluginOption("ssdeep_max_mb", "int", 32, "ssdeep size limit (MB)",
                     "Skip ssdeep for samples larger than this.", minimum=1, maximum=4096),
    ]

    def run(self, ctx) -> None:
        path = ctx.sample_path
        hashes = hash_file(path, HASH_ALGORITHMS)
        if not hashes:
            raise RuntimeError(f"cannot read sample: {path}")
        result = {name: hashes.get(name, "") for name in HASH_ALGORITHMS}
        result["ssdeep"] = ""
        try:
            size = os.path.getsize(path)
        except OSError:
            size = 0
        if self.opt("ssdeep", True) and not ctx.cancelled:
            limit = int(self.opt("ssdeep_max_mb", 32) or 32) * 1024 * 1024
            if size <= limit:
                result["ssdeep"] = ssdeep_file(path, size)
            else:
                self.log.info("ssdeep skipped: %d bytes > %d", size, limit)

        existing = ctx.report.static.get("hashes")
        merged = dict(result)
        if isinstance(existing, dict):  # keep keys added by other plugins (imphash from "pe")
            for key, value in existing.items():
                if key not in merged:
                    merged[key] = value
        ctx.report.static["hashes"] = merged

        sample = ctx.sample
        for key in ("md5", "sha1", "sha256"):
            if not getattr(sample, key, "") and result.get(key):
                setattr(sample, key, result[key])
