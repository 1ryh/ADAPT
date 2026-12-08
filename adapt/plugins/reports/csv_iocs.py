"""IOC export: ``iocs.csv`` and a STIX 2.1 bundle (``iocs.stix.json``).

Works from ``ctx.report`` alone, so ``adapt-cli report <report.json>``
regenerates identical files (STIX ids are deterministic ``uuid5`` values).
"""

from __future__ import annotations

import csv
import io
from pathlib import Path

from adapt.core.plugin import PluginOption, Reporter
from adapt.plugins.reports import _stix
from adapt.plugins.reports._common import atomic_write_text, ioc_rows

CSV_COLUMNS = ["type", "value", "defanged", "sources", "context", "confidence", "whitelisted"]
BATCH_EXTRA_COLUMNS = ["sample_name", "sample_sha256"]
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _cell(value: str, escape_formulas: bool) -> str:
    value = value or ""
    if escape_formulas and value.startswith(_FORMULA_PREFIXES):
        return "'" + value  # neutralise spreadsheet formula injection (CSV opened in Excel)
    return value


def csv_text(rows: list[dict], escape_formulas: bool = True, extra_columns: list[str] | None = None) -> str:
    columns = CSV_COLUMNS + list(extra_columns or [])
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=columns, extrasaction="ignore", lineterminator="\r\n")
    writer.writeheader()
    for row in rows:
        out = {
            "type": row["type"],
            "value": _cell(row["value"], escape_formulas),
            "defanged": _cell(row["defanged"], escape_formulas),
            "sources": "; ".join(row["sources"]),
            "context": _cell(row["context"], escape_formulas),
            "confidence": row["confidence"],
            "whitelisted": "true" if row["whitelisted"] else "false",
        }
        for col in extra_columns or []:
            out[col] = _cell(str(row.get(col, "")), escape_formulas)
        writer.writerow(out)
    return buf.getvalue()


class CsvIocs(Reporter):
    name = "csv_iocs"
    title = "IOC export (CSV / STIX 2.1)"
    description = ("Writes iocs.csv and a STIX 2.1 bundle (iocs.stix.json) with indicators, the analysed sample "
                   "as malware object and 'indicates' relationships.")
    order = 200
    options = [
        PluginOption("include_whitelisted", "bool", False, "Include whitelisted IOCs",
                     "Also export IOCs flagged as whitelisted / benign infrastructure"),
        PluginOption("stix", "bool", True, "Write STIX 2.1 bundle", "Write iocs.stix.json next to iocs.csv"),
        PluginOption("escape_formulas", "bool", True, "Escape spreadsheet formulas",
                     "Prefix values starting with = + - @ with ' so the CSV is safe to open in Excel"),
    ]

    # ------------------------------------------------------------------ single
    def write(self, ctx) -> list[str]:
        include_wl = bool(self.opt("include_whitelisted", False))
        out = Path(ctx.output_dir)
        out.mkdir(parents=True, exist_ok=True)
        written: list[str] = []
        rows = ioc_rows(ctx.report, include_wl)
        csv_path = out / "iocs.csv"
        atomic_write_text(csv_path, csv_text(rows, bool(self.opt("escape_formulas", True))), encoding="utf-8-sig")
        written.append(str(csv_path))
        if self.opt("stix", True):
            bundle = _stix.build_bundle([ctx.report], include_wl)
            stix_path = out / "iocs.stix.json"
            atomic_write_text(stix_path, _stix.bundle_json(bundle))
            written.append(str(stix_path))
            skipped = _stix.unsupported_types(ctx.report, include_wl)
            if skipped:
                self.log.debug("IOC types without STIX pattern (CSV only): %s", skipped)
        self.log.info("Exported %d IOC(s) to %s", len(rows), csv_path)
        return written

    # ------------------------------------------------------------------- batch
    def write_batch(self, contexts, out_dir: str) -> list[str]:
        if not contexts:
            return []
        include_wl = bool(self.opt("include_whitelisted", False))
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        rows: list[dict] = []
        for ctx in contexts:
            sample = ctx.report.sample
            for row in ioc_rows(ctx.report, include_wl):
                row["sample_name"] = sample.name
                row["sample_sha256"] = sample.sha256
                rows.append(row)
        written = []
        csv_path = out / "iocs.csv"
        atomic_write_text(csv_path, csv_text(rows, bool(self.opt("escape_formulas", True)), BATCH_EXTRA_COLUMNS),
                          encoding="utf-8-sig")
        written.append(str(csv_path))
        if self.opt("stix", True):
            stix_path = out / "iocs.stix.json"
            atomic_write_text(stix_path, _stix.bundle_json(_stix.build_bundle([c.report for c in contexts],
                                                                               include_wl)))
            written.append(str(stix_path))
        return written
