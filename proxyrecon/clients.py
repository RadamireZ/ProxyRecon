"""Chi apre una connessione TLS: il programma (impronta del ClientHello) e il container.

Serve a ricordare chi non accetta la CA del proxy. L'indirizzo di un container non basta: cambia a ogni
"docker run" e Docker lo riassegna subito a un altro.
"""

from __future__ import annotations

import asyncio
import hashlib
import http.client
import json
import re
import socket
from dataclasses import dataclass, field
from urllib.parse import quote

DOCKER_SOCKET = "/var/run/docker.sock"
# Estensioni diverse a ogni connessione dello stesso programma: nome dell'host, ALPN, padding,
# ripresa della sessione, early data, cookie.
_VARIABLE = {0, 16, 21, 35, 41, 42, 44}
# File montati e variabili che decidono di quali CA si fida un container.
_TRUST = re.compile(r"cert|ssl|tls|pki|trust|ca[-_]|cainfo|\.(pem|crt|jks)\b", re.I)


@dataclass
class Program:
    """Un programma visto su una macchina o in un container."""
    ok: bool = False                                    # ha accettato la CA almeno una volta
    refused: set[str] = field(default_factory=set)      # host per cui l'ha rifiutata
    used: set[str] = field(default_factory=set)         # host a cui ha inviato richieste
    closed: set[str] = field(default_factory=set)       # host lasciati una volta senza dire nulla

    def silent_refusal(self, host: str) -> bool:
        """Ha chiuso subito dopo il certificato, senza un errore: così rifiutano curl e GnuTLS (git, wget), che lo
        verificano a handshake finito. Chi ha già accettato la CA può anche aver aperto una connessione di troppo,
        come fanno i browser: conta solo se succede due volte per un host a cui non ha mai inviato richieste."""
        if self.ok and (host in self.used or host not in self.closed):
            self.closed.add(host)
            return False
        return True


@dataclass
class Handshake:
    """Una connessione TLS intercettata, finché non si sa se il programma accetta la CA."""
    ident: str                      # macchina o container
    fp: str                         # impronta del programma
    name: str
    host: str
    probe: asyncio.Future | None    # da risolvere: altre connessioni aspettano l'esito di questa
    at: float


def accepts(programs: dict[str, Program], fp: str, host: str) -> bool | None:
    """Il programma fp, tra quelli della stessa macchina o container, accetta la CA per host? None: non si sa.
    Chi l'ha accettata altrove la rifiuta solo per quell'host (certificate pinning), gli altri per tutti.
    Se rifiutano tre programmi diversi e nessuno accetta, manca la CA: non si prova con gli altri."""
    me = programs.get(fp, Program())
    if me.ok:
        return host not in me.refused
    if me.refused or (sum(bool(p.refused) for p in programs.values()) >= 3 and not any(p.ok for p in programs.values())):
        return False
    return None


def _digest(value) -> str:
    return hashlib.sha256(repr(value).encode()).hexdigest()[:16]


def _plain(values) -> list[int]:
    """Senza i valori GREASE (0x0a0a, 0x1a1a...) che i browser inseriscono a caso."""
    return [v for v in values if v & 0x0F0F != 0x0A0A]


def fingerprint(hello) -> str:
    """Le opzioni TLS offerte da un programma (come JA3), tranne ciò che varia da una connessione all'altra.
    Le estensioni sono ordinate: Chrome e rustls ne mescolano l'ordine."""
    ext = dict(hello.extensions)
    groups, signatures = ([int.from_bytes(b[i:i + 2], "big") for i in range(2, len(b), 2)]
                          for b in (ext.get(10, b""), ext.get(13, b"")))
    return _digest((_plain(hello.cipher_suites), sorted(_plain(ext.keys() - _VARIABLE)), _plain(groups), _plain(signatures)))


class _Docker(http.client.HTTPConnection):
    def __init__(self) -> None:
        super().__init__("docker", timeout=2)

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(DOCKER_SOCKET)


def _get(conn: http.client.HTTPConnection, path: str):
    try:
        conn.request("GET", path)
        return json.load(conn.getresponse())
    finally:
        conn.close()


def container(ip: str) -> dict | None:
    """Il container con questo indirizzo: nome dell'immagine e impronta di ciò che decide se accetta la CA
    (immagine, file montati, variabili), la stessa a ogni avvio. None se non è un container o Docker non risponde."""
    try:
        for c in _get(_Docker(), "/containers/json"):
            nets = c["NetworkSettings"]["Networks"].values()
            if ip in {n.get(k) for n in nets for k in ("IPAddress", "GlobalIPv6Address")}:
                env = _get(_Docker(), f"/containers/{c['Id']}/json")["Config"]["Env"] or []
                mounts = [f"{m.get('Source')}:{m['Destination']}" for m in c["Mounts"]]
                return {"ident": _digest((c["ImageID"], sorted(x for x in env + mounts if _TRUST.search(x)))), "name": c["Image"]}
    except (OSError, ValueError, KeyError, TypeError):  # niente Docker, o container finito nel frattempo
        pass
    return None


def ask(web, ip: str) -> dict | None:
    """La stessa domanda posta dal motore, che non è root, al controller attraverso il pannello."""
    host = "127.0.0.1" if web.listen in ("", "0.0.0.0", "::") else web.listen
    return _get(http.client.HTTPConnection(host, web.port, timeout=3), f"/api/container?ip={quote(ip)}")
