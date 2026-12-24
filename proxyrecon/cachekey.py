"""Impronte delle richieste.

- key:  chiave esatta. Coincide se metodo, schema, host (e indirizzo, se non è
        quello dell'host), porta, path+query (normalizzata), body e header
        (esclusi quelli ignorati) coincidono.
- lkey: come key, escludendo anche gli header che l'apprendimento ha scoperto
        irrilevanti per quell'host (learned_key).
- rkey: la "risorsa" (key senza header): raggruppa le richieste da confrontare
        per l'apprendimento.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Iterable
from urllib.parse import unquote_to_bytes

Headers = Iterable[tuple[bytes, bytes]]

# Header di risposta che contano per dire "due risposte sono uguali";
# gli altri (date, request-id, cookie di tracking...) cambiano a ogni risposta.
RESPONSE_COMPARE_HEADERS = (
    b"content-type", b"content-encoding", b"content-language", b"location", b"vary",
    b"access-control-allow-origin", b"access-control-allow-credentials",
    b"www-authenticate", b"content-disposition", b"content-range",
)

AGENT = "user-agent"
# Lo User-Agent di un client qualsiasi: parole, prodotto/versione e commenti tra parentesi, anche
# con una coppia interna dopo uno spazio: "(Linux; Android 12; Pixel 4a (5G))".
# Un payload (${jndi:...}, ' OR 1=1, SLEEP(5), () { :; };) non lo è.
_TEXT = rb"[\w .,;:/+@&-]"
_PART = (rb"(?:[\w.+-]+(?:/[\w.+-]+)?|Silk-Accelerated=\w+|\[" + _TEXT + rb"*\]"
         rb"|\((?:" + _TEXT + rb"|(?<= )\(" + _TEXT + rb"*\))*\))")
_CLIENT = re.compile(_PART + rb"(?: +" + _PART + rb")*")
# Chi si presenta come loro lo fa apposta: cloaking, WAF che li lasciano passare.
_CRAWLER = re.compile(rb"(?i)googlebot|bingbot|yandex|baidu|duckduckbot|slurp|facebookexternalhit")


@dataclass(frozen=True)
class KeyConfig:
    ignore_headers: frozenset[str]
    sort_query: bool
    ignore_query_params: frozenset[bytes]

    @classmethod
    def from_cache_config(cls, c) -> "KeyConfig":
        return cls(
            ignore_headers=frozenset(h.lower() for h in c.ignore_headers),
            sort_query=c.sort_query,
            ignore_query_params=frozenset(p.encode() for p in c.ignore_query_params),
        )

    def fingerprint(self) -> str:
        """Cambia quando cambiano le regole della chiave: le chiavi salvate vanno ricalcolate."""
        return hashlib.sha256(repr((
            sorted(self.ignore_headers), self.sort_query, sorted(self.ignore_query_params), 3,
        )).encode()).hexdigest()[:16]


def _feed(h, data: bytes) -> None:
    h.update(len(data).to_bytes(8, "big"))
    h.update(data)


def normalize_path(path: bytes, kc: KeyConfig) -> bytes:
    base, sep, query = path.partition(b"?")
    if not sep:
        return path
    params = [p for p in query.split(b"&")
              if unquote_to_bytes(p.split(b"=", 1)[0].replace(b"+", b" ")) not in kc.ignore_query_params]
    if kc.sort_query:
        params.sort()
    return base + b"?" + b"&".join(params) if params else base


def normalized_headers(headers: Headers, ignore: Iterable[str]) -> list[tuple[bytes, bytes]]:
    ignore = set(ignore)
    return sorted((k.lower(), v) for k, v in headers if k.decode("latin-1").lower() not in ignore)


def _resource_hash(method: str, scheme: str, host: str, port: int, path: bytes, body: bytes, kc: KeyConfig):
    h = hashlib.sha256()
    _feed(h, method.upper().encode())
    _feed(h, scheme.lower().encode())
    _feed(h, host.lower().encode("utf-8", "surrogateescape"))
    _feed(h, str(port).encode())
    _feed(h, normalize_path(path, kc))
    _feed(h, body or b"")
    return h


def resource_key(method, scheme, host, port, path, body, kc: KeyConfig) -> str:
    return _resource_hash(method, scheme, host, port, path, body, kc).hexdigest()


def compute_key(method, scheme, host, port, path, headers: Headers, body, kc: KeyConfig,
                extra_ignore: Iterable[str] = ()) -> str:
    h = _resource_hash(method, scheme, host, port, path, body, kc)
    norm = normalized_headers(headers, kc.ignore_headers | set(extra_ignore))
    _feed(h, str(len(norm)).encode())
    for name, value in norm:
        _feed(h, name)
        _feed(h, value)
    return h.hexdigest()


def ordinary_agent(headers: Headers) -> bool:
    """False se lo User-Agent è lì per ottenere qualcosa: un payload o un crawler noto."""
    agents = [v for k, v in headers if k.lower() == b"user-agent"]
    return len(agents) < 2 and all(_CLIENT.fullmatch(v) and not _CRAWLER.search(v) for v in agents)


def learned_key(method, scheme, host, port, path, headers: Headers, body, kc: KeyConfig,
                learned: Iterable[str] | None) -> str | None:
    """Chiave senza gli header appresi. None se non ce ne sono, o se lo User-Agent è tra quelli appresi
    ma non è ordinario: quella richiesta deve sempre arrivare al server."""
    if not learned or (AGENT in learned and not ordinary_agent(headers)):
        return None
    return compute_key(method, scheme, host, port, path, headers, body, kc, learned)


def ascii_host(host: str) -> str:
    """Nome in minuscolo e in punycode: lo stesso host arriva come "münchen.de" dal DNS e
    come "xn--mnchen-3ya.de" nell'header Host."""
    host = host.lower()
    try:
        return host if host.isascii() else host.encode("idna").decode()
    except UnicodeError:
        return host


def request_parts(req, host: str = "") -> tuple:
    """(method, scheme, host, port, path, headers, body) da una mitmproxy.http.Request.
    host: "nome@indirizzo" quando la connessione va altrove rispetto a quel nome."""
    return (req.method, req.scheme, host or ascii_host(req.pretty_host), req.port, req.data.path,
            req.headers.fields, req.raw_content or b"")


def response_hash(status_code: int, headers: Headers, body: bytes) -> str:
    h = hashlib.sha256()
    _feed(h, str(status_code).encode())
    wanted = {}
    for k, v in headers:
        k = k.lower()
        if k in RESPONSE_COMPARE_HEADERS:
            wanted.setdefault(k, []).append(v)
    for k in sorted(wanted):
        _feed(h, k)
        for v in wanted[k]:
            _feed(h, v)
    _feed(h, body or b"")
    return h.hexdigest()


def dns_key(name: str, qtype: int, qclass: int) -> str:
    h = hashlib.sha256()
    _feed(h, b"dns")
    _feed(h, name.lower().rstrip(".").encode("utf-8", "surrogateescape"))
    _feed(h, str(qtype).encode())
    _feed(h, str(qclass).encode())
    return h.hexdigest()
