"""Example ADAPT drop-in plugin.

Copy this file, rename the classes and change ``name`` to create your own
plugin. Files in this ``plugins`` folder (next to ADAPT.exe, or in
``%APPDATA%\\ADAPT\\plugins``) are loaded at start-up - no rebuild needed.

Both example plugins are **disabled by default** (``enabled_by_default =
False``). Enable them in the GUI (Settings -> Plugins) or with::

    adapt-cli analyze sample.exe --enable example_packed_beacon,example_long_cmdline

Full reference: ``docs/PLUGIN_DEVELOPMENT.md``.
"""

from __future__ import annotations

from adapt.core.models import Finding
from adapt.core.plugin import PluginOption, PostProcessor, Signature


class ExamplePackedBeacon(PostProcessor):
    """Post-processor: high-entropy sample that also talked to the network."""

    name = "example_packed_beacon"
    title = "Example: packed sample with network activity"
    description = ("Demonstrates a drop-in post-processor. Flags samples whose file entropy is above "
                   "a threshold and that contacted at least one non-whitelisted host.")
    order = 60                      # < 500 -> runs before the behaviour signatures
    enabled_by_default = False
    version = "1.0"
    author = "Your name"
    options = [
        PluginOption("entropy_threshold", "float", 7.2, "Entropy threshold",
                     "Minimum file entropy (0-8) to consider the sample packed", minimum=0, maximum=8),
        PluginOption("severity", "int", 6, "Finding severity", minimum=1, maximum=10),
    ]

    def run(self, ctx) -> None:
        entropy = float(ctx.report.static.get("fileinfo", {}).get("entropy", 0) or 0)
        hosts = sorted({c.dst_ip for c in ctx.report.network.connections
                        if c.dst_ip and not (c.noise or c.whitelisted)})
        # raw, plugin-specific data goes into report.static / report.dynamic under the plugin name
        ctx.report.dynamic[self.name] = {"entropy": entropy, "hosts": hosts}
        if entropy >= float(self.opt("entropy_threshold")) and hosts:
            ctx.report.add_finding(Finding(
                id="EXAMPLE-001",
                name=self.title,
                description=self.description,
                severity=int(self.opt("severity")),
                category="example",
                mitre=["T1027.002", "T1071"],
                evidence=[f"file entropy {entropy:.2f}"] + [f"contacted {h}" for h in hosts[:10]],
                source=self.name,
            ))


class ExampleLongCommandLine(Signature):
    """Code signature: unusually long command lines inside the sample's process tree."""

    name = "example_long_cmdline"
    title = "Example: very long command line"
    description = "A process in the sample tree used an unusually long command line (often obfuscation)."
    enabled_by_default = False
    severity = 4
    mitre = ["T1027"]
    signature_category = "defense_evasion"
    options = [PluginOption("min_length", "int", 1024, "Minimum length", minimum=100)]

    def evaluate(self, ctx) -> list[Finding]:
        limit = int(self.opt("min_length"))
        evidence = [f"{p.name} (pid {p.pid}): {len(p.command_line)} characters"
                    for p in ctx.report.tree_processes() if len(p.command_line or "") >= limit]
        return [self.finding(evidence, finding_id="EXAMPLE-002")] if evidence else []
