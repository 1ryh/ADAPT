"""Command extraction, PowerShell decoding and command tagging (order 15).

* one ``CommandEvent(kind="process")`` per process of the sample's tree that has a
  command line (``interpreter`` = canonical interpreter / LOLBin name or the image name);
  console hosts that Windows starts by itself (``conhost.exe 0x4``) are skipped;
* PowerShell ``-EncodedCommand`` values (every abbreviation, ``-``/``/`` prefix, any case)
  and ``FromBase64String('...')`` literals found in any command, in already decoded content
  and - for script samples - in the sample text itself are decoded (nested layers included)
  into ``CommandEvent(kind="powershell_decoded", command=<encoded fragment>, decoded=<text>)``
  (for top-level layers of a script sample ``command`` is the whole source line, so that
  flags such as ``-WindowStyle Hidden`` next to the encoded value are tagged too);
* every ``CommandEvent`` of the report (all kinds, also those added by monitors / static
  analyzers) is tagged from the dictionary in ``_command_tags.TAGS``; tags are merged
  without duplicates.

``report.meta["command_tags"]`` = ``{tag: number of commands}``.
"""

from __future__ import annotations

import re

from adapt.core.filetypes import SCRIPT_CATEGORIES
from adapt.core.models import CommandEvent
from adapt.core.plugin import PluginOption, PostProcessor

from adapt.plugins.post._command_tags import detect_interpreter, tag_text
from adapt.plugins.post._common import bool_opt, int_opt, merge_tags, tree_pids
from adapt.plugins.post._psdecode import MAX_INPUT_CHARS, find_encoded, looks_like_powershell

SOURCE = "post:commands"
_PS_INTERPRETERS = {"powershell.exe", "pwsh.exe", "powershell_ise.exe"}
_MAX_FRAGMENT = 8192
_MAX_LINE = 4096
# Console hosts that Windows attaches to every console process ("\??\C:\WINDOWS\system32\conhost.exe 0x4",
# "... 0xffffffff -ForceV1") are not commands of the sample. An explicit "conhost.exe --headless ..." still is.
_AUTO_CONHOST_RE = re.compile(
    r"(?i)^\\\?\?\\[a-z]:\\windows\\(?:system32|syswow64|sysnative)\\conhost\.exe"
    r"(?:\s+0x[0-9a-f]+)?(?:\s+-forcev1)?\s*$")


class Commands(PostProcessor):
    name = "commands"
    title = "Commands, PowerShell decoding & tags"
    description = ("Builds command events for the process tree, decodes PowerShell -EncodedCommand / "
                   "FromBase64String payloads (nested) and tags every command (download, AMSI bypass, ...).")
    order = 15
    options = [
        PluginOption("decode_depth", "int", 3, "Decoding depth",
                     "Maximum nested decoding depth (encoded command inside an encoded command ...).",
                     minimum=1, maximum=10),
        PluginOption("max_decoded", "int", 200, "Maximum decoded layers",
                     "Maximum number of decoded layers added to the report.", minimum=0, maximum=10000),
        PluginOption("max_decoded_chars", "int", 100000, "Maximum decoded characters",
                     "Maximum characters kept per decoded layer.", minimum=1000, maximum=10000000),
        PluginOption("scan_script_sample", "bool", True, "Scan script samples",
                     "Also decode encoded commands / Base64 literals found in a script sample's text."),
    ]

    def run(self, ctx) -> None:
        report = ctx.report
        pids = tree_pids(ctx)
        self._budget = int_opt(self, "max_decoded", 200)
        self._depth = int_opt(self, "decode_depth", 3, 1)
        self._max_chars = int_opt(self, "max_decoded_chars", 100000, 1000)
        self._seen: set = set()
        self._added = 0
        self._index = {(c.command.strip().lower(), c.kind): c for c in report.commands}
        self._decoded_texts = {c.decoded.strip().lower() for c in report.commands
                               if c.kind == "powershell_decoded" and c.decoded}
        ps_sample = report.sample.category == "script_ps1"

        # 1. one event per process of the tree with a command line
        created = 0
        for proc in report.processes:
            if ctx.cancelled:
                return
            cmdline = (proc.command_line or "").strip()
            if not cmdline or not (proc.in_tree or proc.pid in pids) or _AUTO_CONHOST_RE.match(cmdline):
                continue
            interp = detect_interpreter(proc.image or proc.name, cmdline)
            existing = self._index.get((cmdline.lower(), "process"))
            if existing is not None:
                existing.interpreter = existing.interpreter or interp
                existing.pid = existing.pid or proc.pid
                existing.timestamp = existing.timestamp or proc.start_time
                continue
            ev = report.add_command(CommandEvent(kind="process", command=cmdline, interpreter=interp, pid=proc.pid,
                                                 timestamp=proc.start_time, source=SOURCE))
            self._index[(cmdline.lower(), "process")] = ev
            created += 1

        # 2. decode encoded commands / Base64 literals in every command (and decoded content)
        for ev in list(report.commands):
            if ctx.cancelled:
                return
            if not ev.interpreter and ev.kind == "process":
                ev.interpreter = detect_interpreter("", ev.command)
            ps = (ev.kind.startswith("powershell") or ev.interpreter.lower() in _PS_INTERPRETERS
                  or (ev.kind == "script_static" and ps_sample))
            self._decode(report, ev.command, ps, ev)
            if ev.decoded:
                self._decode(report, ev.decoded, ps or looks_like_powershell(ev.command), ev)

        # 3. script samples: the sample text itself (static-only runs get decoded layers too)
        if bool_opt(self, "scan_script_sample", True) and report.sample.category in SCRIPT_CATEGORIES:
            text = self._sample_text(ctx)
            if text:
                self._decode(report, text, ps_sample, None)
            for extra in self._static_script_texts(report):
                self._decode(report, extra, ps_sample, None)

        # 4. tag every command event
        tag_counts: dict[str, int] = {}
        for ev in report.commands:
            try:
                ev.tags = merge_tags(ev.tags, tag_text(f"{ev.command}\n{ev.decoded}", ev.kind))
            except Exception as exc:  # pragma: no cover - defensive
                self.log.debug("tagging failed for %r: %s", ev.command[:80], exc)
            for tag in ev.tags:
                if not tag.startswith("also:"):
                    tag_counts[tag] = tag_counts.get(tag, 0) + 1
        report.meta["command_tags"] = dict(sorted(tag_counts.items(), key=lambda kv: (-kv[1], kv[0])))
        self.log.info("Commands: %d process command(s) added, %d decoded layer(s), %d command(s) tagged",
                      created, self._added, sum(1 for c in report.commands if any(
                          not t.startswith("also:") for t in c.tags)))

    # ---------------------------------------------------------------- helpers
    def _decode(self, report, text: str, powershell: bool, origin) -> None:
        if not text or self._budget <= 0:
            return
        try:
            layers = find_encoded(text, powershell_context=powershell, max_depth=self._depth,
                                  max_layers=self._budget, seen=self._seen)
        except Exception as exc:  # never let one odd command break the phase
            self.log.debug("decoding failed: %s", exc)
            return
        for layer in layers:
            if self._budget <= 0:
                break
            decoded = layer.decoded[:self._max_chars]
            key = decoded.strip().lower()
            if not key or key in self._decoded_texts:
                continue
            fragment = layer.fragment if len(layer.fragment) <= _MAX_FRAGMENT else layer.fragment[:_MAX_FRAGMENT] + "..."
            command = fragment
            if origin is None and layer.depth <= 1:
                # script sample: the whole source line gives the layer its context (-w hidden, IEX, ...)
                command = self._line_of(text, layer) or fragment
            if layer.method.startswith("encodedcommand"):
                interp = "powershell.exe"
            else:
                interp = (origin.interpreter if origin is not None and origin.interpreter else "") or (
                    "powershell.exe" if powershell else "")
            existing = self._index.get((command.strip().lower(), "powershell_decoded"))
            if existing is not None and existing.decoded and command != fragment:
                # another layer of the same line is already reported - fall back to the fragment
                command = fragment
                existing = self._index.get((command.strip().lower(), "powershell_decoded"))
            if existing is not None:
                existing.decoded = existing.decoded or decoded
                continue
            ev = report.add_command(CommandEvent(
                kind="powershell_decoded", command=command, interpreter=interp, decoded=decoded,
                pid=origin.pid if origin is not None else 0,
                timestamp=origin.timestamp if origin is not None else "",
                source=SOURCE if origin is not None else SOURCE + ":sample"))
            self._index[(command.strip().lower(), "powershell_decoded")] = ev
            self._decoded_texts.add(key)
            self._budget -= 1
            self._added += 1

    @staticmethod
    def _line_of(text: str, layer) -> str:
        """Source line of ``text`` that contains the layer's Base64 value ('' if not found / too long)."""
        fragment = layer.fragment
        if layer.method.startswith("encodedcommand") and " " in fragment.strip():
            fragment = fragment.strip().split(None, 1)[1]      # the Base64 value after the flag
        needle = fragment.strip().strip("'\"")[:64]
        idx = text.find(needle) if len(needle) >= 8 else -1
        if idx < 0:
            return ""
        start = text.rfind("\n", 0, idx) + 1
        end = text.find("\n", idx)
        line = text[start:end if end >= 0 else len(text)].strip()
        return line if 0 < len(line) <= _MAX_LINE else ""

    def _sample_text(self, ctx) -> str:
        try:
            data = ctx.file_data()[:MAX_INPUT_CHARS * 2]
        except Exception as exc:
            self.log.debug("cannot read the sample: %s", exc)
            return ""
        if not data:
            return ""
        if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
            enc = "utf-16-le" if data[:2] == b"\xff\xfe" else "utf-16-be"
            return data[2:].decode(enc, errors="replace")
        if len(data) >= 4 and data[1:4:2] == b"\x00\x00":  # BOM-less UTF-16LE
            return data.decode("utf-16-le", errors="replace")
        return data.decode("utf-8", errors="replace").lstrip("\ufeff")

    @staticmethod
    def _static_script_texts(report, limit: int = 200) -> list[str]:
        """Texts already de-obfuscated by a static script analyzer (best effort, format agnostic)."""
        script = report.static.get("script") if isinstance(report.static, dict) else None
        if not isinstance(script, dict):
            return []
        out: list[str] = []
        for key in ("decoded_layers", "decoded", "layers", "deobfuscated"):
            items = script.get(key)
            if isinstance(items, str):
                items = [items]
            if not isinstance(items, list):
                continue
            for item in items:
                if isinstance(item, str):
                    out.append(item)
                elif isinstance(item, dict):
                    for field_name in ("decoded", "content", "text", "value", "code"):
                        if isinstance(item.get(field_name), str):
                            out.append(item[field_name])
                            break
                if len(out) >= limit:
                    return out
        return out
