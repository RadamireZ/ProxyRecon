"""Regole di target (quali host vanno in cache) e di scadenza (TTL)."""

from __future__ import annotations

import fnmatch
import ipaddress
import logging
import os
import re
from pathlib import Path

from proxyrecon.cachekey import ascii_host
from proxyrecon.config import CacheConfig

log = logging.getLogger("proxyrecon.rules")

_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def parse_ttl(text: str | int | None) -> int | None:
    """"30s" / "10m" / "2h" / "7d" / 45 -> secondi. "" o 0 -> None (nessuna scadenza)."""
    if text in (None, "", 0, "0"):
        return None
    if isinstance(text, int):
        return text
    m = re.fullmatch(r"\s*(\d+)\s*([smhd]?)\s*", str(text).lower())
    if not m:
        raise ValueError(f"TTL non valido: {text!r} (usa ad es. 30s, 10m, 2h, 7d)")
    return int(m.group(1)) * _UNITS[m.group(2) or "s"]


class HostPatterns:
    """Pattern di host: "example.com", "*.example.com", ".example.com" (dominio e
    sottodomini), glob qualsiasi, IP o CIDR ("10.0.0.0/8"), URL (conta solo l'host)."""

    def __init__(self, patterns: list[str]):
        self.globs: list[str] = []
        self.nets: list[ipaddress._BaseNetwork] = []
        for raw in patterns:
            p = raw.strip().lower()
            if not p or p.startswith("#"):
                continue
            try:
                self.nets.append(ipaddress.ip_network(p, strict=False))
                continue
            except ValueError:
                pass
            p = re.sub(r":\d+$", "", p.split("://", 1)[-1].split("/", 1)[0])  # URL o host:porta -> host
            name = ascii_host(p.removeprefix("."))
            self.globs += [name, "*." + name] if p.startswith(".") else [name]

    def __bool__(self) -> bool:
        return bool(self.globs or self.nets)

    def __len__(self) -> int:
        return len(self.globs) + len(self.nets)

    def match(self, host: str) -> bool:
        host = ascii_host(host).rstrip(".").strip("[]")
        if self.nets:
            try:
                ip = ipaddress.ip_address(host)
                if any(ip in n for n in self.nets):
                    return True
            except ValueError:
                pass
        return any(fnmatch.fnmatchcase(host, g) for g in self.globs)


class _FileBacked:
    """Lista da config + file (un pattern per riga). Il file viene riletto quando cambia; se smette
    di essere leggibile resta in uso l'ultima versione letta."""

    def __init__(self, inline: list[str], path: str):
        self.inline = inline
        self.path = Path(path) if path else None
        self.mtime: float | None = None
        self.error = ""
        self.patterns = HostPatterns(inline)
        self.reload()

    @property
    def ready(self) -> bool:
        """False se c'è un file configurato che non è mai stato letto."""
        return self.path is None or self.mtime is not None

    def reload(self) -> bool:
        if not self.path:
            return False
        try:
            mtime = os.stat(self.path).st_mtime
            if mtime == self.mtime:
                self.error = ""
                return False
            lines = self.path.read_text().splitlines()
        except (OSError, UnicodeDecodeError) as exc:
            self.error = f"{self.path}: {getattr(exc, 'strerror', None) or exc}"
            return False
        self.mtime, self.error = mtime, ""
        self.patterns = HostPatterns(self.inline + lines)
        return True


class TargetScope:
    """Decide se un host è nel perimetro della cache."""

    def __init__(self, c: CacheConfig):
        self.include = _FileBacked(c.include_hosts, c.include_file)
        self.exclude = _FileBacked(c.exclude_hosts, c.exclude_file)

    def reload(self) -> None:
        if self.include.reload() | self.exclude.reload():
            log.info("Liste target ricaricate: %d inclusi, %d esclusi",
                     len(self.include.patterns), len(self.exclude.patterns))

    @property
    def error(self) -> str:
        return "\n".join(
            f"Lista target non leggibile dal proxy ({'resta in uso l’ultima versione' if f.ready else 'finché non lo è, nulla va in cache'}): {f.error}"
            for f in (self.include, self.exclude) if f.error)

    def allows(self, *hosts: str) -> bool:
        """hosts: il nome e, se diverso, l'indirizzo contattato (così valgono anche IP e CIDR)."""
        if not (self.include.ready and self.exclude.ready):
            return False  # meglio non salvare nulla che salvare anche ciò che è fuori target
        if any(self.exclude.patterns.match(h) for h in hosts):
            return False
        return not self.include.patterns or any(self.include.patterns.match(h) for h in hosts)

    def summary(self) -> dict:
        return {"include": len(self.include.patterns), "exclude": len(self.exclude.patterns)}


class TtlPolicy:
    def __init__(self, c: CacheConfig):
        self.default = parse_ttl(c.default_ttl)
        self.rules = [(HostPatterns(r.hosts), [t.lower() for t in r.content_types], parse_ttl(r.ttl))
                      for r in c.ttl_rules]

    def ttl_for(self, host: str, content_type: str) -> int | None:
        ctype = (content_type or "").lower()
        for hosts, ctypes, ttl in self.rules:
            if hosts and not hosts.match(host):
                continue
            if ctypes and not any(ctype.startswith(t) for t in ctypes):
                continue
            return ttl
        return self.default
