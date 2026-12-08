"""Whitelist and noise helpers driven by the ``whitelist`` configuration section.

Whitelisted observations are still *reported*, but they are flagged
(``whitelisted`` / ``noise``) so that signatures and rule generators ignore
them. Plugins should use ``ctx.whitelist`` (cached per analysis) instead of
reading the configuration themselves::

    if ctx.whitelist.domain("www.microsoft.com"): ...
    if ctx.whitelist.registry_noise(r"HKCU\\Software\\Microsoft\\...\\UserAssist\\x"): ...
"""

from __future__ import annotations

import ipaddress
import re
from typing import Iterable
from urllib.parse import urlsplit

from adapt.core.config import Config
from adapt.core.utils import domain_matches, is_ip


def _compile(patterns: Iterable[str]) -> list[re.Pattern]:
    out = []
    for pat in patterns:
        if not pat:
            continue
        try:
            out.append(re.compile(str(pat), re.IGNORECASE))
        except re.error:
            out.append(re.compile(re.escape(str(pat)), re.IGNORECASE))
    return out


class Whitelist:
    def __init__(self, config: Config):
        self.domains = [str(d).lower().strip() for d in config.list_of("whitelist.domains") if d]
        self.ips: set[str] = set()
        self.networks: list = []
        for entry in config.list_of("whitelist.ips"):
            entry = str(entry).strip()
            if not entry:
                continue
            if "/" in entry:
                try:
                    self.networks.append(ipaddress.ip_network(entry, strict=False))
                except ValueError:
                    continue
            else:
                self.ips.add(entry)
        self.processes = {str(p).lower().strip() for p in config.list_of("whitelist.processes") if p}
        self._registry = _compile(config.list_of("whitelist.registry_noise"))
        self._files = _compile(config.list_of("whitelist.file_noise"))

    # ------------------------------------------------------------ network
    def ip(self, value: str) -> bool:
        if not value:
            return False
        value = value.strip()
        if value in self.ips:
            return True
        if self.networks:
            try:
                addr = ipaddress.ip_address(value)
            except ValueError:
                return False
            return any(addr in net for net in self.networks)
        return False

    def domain(self, value: str) -> bool:
        if not value:
            return False
        d = value.strip().lower().rstrip(".")
        if is_ip(d):
            return self.ip(d)
        return domain_matches(d, self.domains)

    def url(self, value: str) -> bool:
        try:
            host = urlsplit(value if "://" in value else "http://" + value).hostname or ""
        except ValueError:
            return False
        return self.domain(host)

    # ------------------------------------------------------------ host
    def process(self, name_or_path: str) -> bool:
        if not name_or_path:
            return False
        base = name_or_path.replace("/", "\\").rsplit("\\", 1)[-1].strip().lower()
        return base in self.processes

    def registry_noise(self, key: str) -> bool:
        return bool(key) and any(p.search(key) for p in self._registry)

    def file_noise(self, path: str) -> bool:
        return bool(path) and any(p.search(path) for p in self._files)
