"""Regole iptables/ip6tables per gli scope trasparenti, ognuno con catene proprie
così si attiva e si spegne indipendentemente dagli altri.

  base    filter/INPUT   -> PROXYRECON_IN       le porte trasparenti accettano solo traffico rediretto
  host    nat/OUTPUT     -> PROXYRECON_HOST     processi dell'host: TCP 80/443 (+ DNS 53)
          filter/OUTPUT  -> PROXYRECON_HOST_Q   blocca HTTP/3 (UDP 443): i browser ripiegano su TCP
  docker  nat/PREROUTING -> PROXYRECON_DOCKER   container dalle bridge docker0 / br-*
          filter/FORWARD -> PROXYRECON_DOCKER_Q

Il traffico del proxy (utente dedicato) è escluso: niente loop. Il DNS è solo IPv4.
"""

from __future__ import annotations

import logging
import shlex
import shutil
import subprocess

from proxyrecon.config import Config

log = logging.getLogger("proxyrecon.net")

PREFIX = "PROXYRECON_"
_HOOKS = [("nat", "OUTPUT"), ("nat", "PREROUTING"), ("filter", "INPUT"), ("filter", "OUTPUT"), ("filter", "FORWARD")]
_CHAINS = {
    "base": [("filter", PREFIX + "IN")],
    "host": [("nat", PREFIX + "HOST"), ("filter", PREFIX + "HOST_Q")],
    "docker": [("nat", PREFIX + "DOCKER"), ("filter", PREFIX + "DOCKER_Q")],
}


class RedirectError(RuntimeError):
    pass


def _binaries() -> list[str]:
    return [b for b in ("iptables", "ip6tables") if shutil.which(b)]


def _ipt(binary: str, table: str, args: list[str], check: bool = True) -> subprocess.CompletedProcess:
    cmd = [binary, "-w", "-t", table, *args]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if check and res.returncode != 0:
        raise RedirectError(f"{shlex.join(cmd)}: {res.stderr.strip() or res.stdout.strip()}")
    return res


def build_rules(part: str, cfg: Config, proxy_uid: int, ipv6: bool = False) -> list[tuple[str, list[str]]]:
    """Regole (tabella, argomenti) di una parte: base | host | docker."""
    p = cfg.proxy
    ports = ",".join(str(x) for x in p.intercept_ports)
    local = ["-m", "addrtype", "--dst-type", "LOCAL", "-j", "RETURN"]
    dns = cfg.dns.enabled and not ipv6
    rules: list[tuple[str, list[str]]] = []

    if part == "base":
        chain = PREFIX + "IN"
        rules.append(("filter", ["-N", chain]))
        protected = [p.host_port, p.docker_port] + ([p.dns_docker_port] if dns else [])
        for proto in ("tcp", "udp"):
            for port in protected:
                rules.append(("filter", ["-A", chain, "-p", proto, "--dport", str(port),
                                         "-m", "conntrack", "!", "--ctstate", "DNAT", "-j", "DROP"]))
        rules.append(("filter", ["-I", "INPUT", "1", "-j", chain]))
        return rules

    if part == "host":
        chain, tport, dport = PREFIX + "HOST", p.host_port, p.dns_host_port
        rules += [("nat", ["-N", chain]),
                  ("nat", ["-A", chain, "-m", "owner", "--uid-owner", str(proxy_uid), "-j", "RETURN"]),
                  ("nat", ["-A", chain, *local])]
        hooks = [("nat", ["-I", "OUTPUT", "1", "-j", chain])]
        qhooks = [["-I", "OUTPUT", "1", "-p", "udp", "-j", chain + "_Q"]]
    else:
        chain, tport, dport = PREFIX + "DOCKER", p.docker_port, p.dns_docker_port
        rules += [("nat", ["-N", chain]), ("nat", ["-A", chain, *local])]
        hooks = [("nat", ["-I", "PREROUTING", "1", "-i", i, "-j", chain]) for i in p.docker_interfaces]
        qhooks = [["-I", "FORWARD", "1", "-i", i, "-p", "udp", "-j", chain + "_Q"] for i in p.docker_interfaces]

    rules.append(("nat", ["-A", chain, "-p", "tcp", "-m", "multiport", "--dports", ports,
                          "-j", "REDIRECT", "--to-ports", str(tport)]))
    if dns:
        for proto in ("udp", "tcp"):
            rules.append(("nat", ["-A", chain, "-p", proto, "--dport", "53", "-j", "REDIRECT", "--to-ports", str(dport)]))
    rules += hooks
    if p.block_quic:
        q = chain + "_Q"
        rules += [("filter", ["-N", q])]
        if part == "host":
            rules.append(("filter", ["-A", q, "-m", "owner", "--uid-owner", str(proxy_uid), "-j", "RETURN"]))
        rules.append(("filter", ["-A", q, "-p", "udp", "--dport", "443", "-j", "REJECT"]))
        rules += [("filter", h) for h in qhooks]
    return rules


def remove(part: str | None = None, binaries: list[str] | None = None) -> None:
    """Rimuove le regole di una parte (o tutte con part=None). Idempotente."""
    chains = [c for k, v in _CHAINS.items() if part in (None, k) for c in v]
    names = {name for _, name in chains}
    for binary in binaries or _binaries():
        for table, hook in _HOOKS:
            res = _ipt(binary, table, ["-S", hook], check=False)
            if res.returncode != 0:
                continue
            for line in res.stdout.splitlines():
                parts = shlex.split(line)
                if len(parts) > 2 and parts[0] == "-A" and any(x in names or (part is None and x.startswith(PREFIX)) for x in parts):
                    _ipt(binary, table, ["-D", *parts[1:]], check=False)
        for table, name in chains:
            _ipt(binary, table, ["-F", name], check=False)
            _ipt(binary, table, ["-X", name], check=False)


def apply(part: str, cfg: Config, proxy_uid: int) -> list[str]:
    """Applica una parte. IPv4 obbligatorio, IPv6 best-effort. Ritorna gli avvisi."""
    binaries = _binaries()
    if "iptables" not in binaries:
        raise RedirectError("iptables non trovato")
    warnings: list[str] = []
    remove(part)
    for binary in binaries:
        try:
            for table, args in build_rules(part, cfg, proxy_uid, ipv6=binary == "ip6tables"):
                _ipt(binary, table, args)
        except RedirectError as exc:
            remove(part, [binary])
            if binary == "iptables":
                raise
            warnings.append(f"IPv6 non intercettato ({part}): {exc}")
            log.warning("IPv6 non intercettato (%s): %s", part, exc)
    return warnings


def active_parts() -> set[str]:
    if not shutil.which("iptables"):
        return set()
    return {part for part, chains in _CHAINS.items()
            if _ipt("iptables", chains[0][0], ["-S", chains[0][1]], check=False).returncode == 0}
