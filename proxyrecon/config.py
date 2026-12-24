"""Caricamento della configurazione (TOML) condivisa da controller, addon e pannello."""

from __future__ import annotations

import dataclasses
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_CONFIG_PATH = Path("/etc/proxyrecon/config.toml")

SCOPES = ("host", "docker", "explicit")
STATES = ("running", "stopped", "off")

# Header esclusi dal confronto tra richieste: hop-by-hop, specifici del proxy
# o ridondanti (host è già nell'URL, content-length è implicito nel body).
DEFAULT_IGNORE_HEADERS = [
    "host", "connection", "keep-alive", "proxy-connection", "proxy-authorization",
    "te", "trailer", "transfer-encoding", "upgrade", "content-length",
]

# Header che l'apprendimento non considera mai irrilevanti: cambiano chi sei
# o cosa ricevi, e sono quelli che si testano in un pentest.
DEFAULT_NEVER_LEARN = [
    "cookie", "authorization", "proxy-authorization", "range", "if-range",
    "if-none-match", "if-modified-since", "if-match", "if-unmodified-since",
    "accept-encoding", "content-type", "origin", "x-forwarded-for", "x-forwarded-host",
    "x-forwarded-proto", "x-real-ip", "x-original-url", "x-rewrite-url", "x-http-method-override",
    "x-api-key", "x-csrf-token", "x-xsrf-token",
    "forwarded", "x-forwarded", "x-forwarded-server", "x-host", "x-original-host", "x-client-ip",
    "client-ip", "true-client-ip", "x-originating-ip", "x-remote-ip", "x-remote-addr",
    "x-cluster-client-ip", "cf-connecting-ip", "x-custom-ip-authorization",
    "x-http-method", "x-method-override",
]

# Testo che riconosce una pagina di blocco: captcha, challenge e limiti superati arrivano
# anche con 200, 202, 302 o 404. In cache nasconderebbero i risultati veri per sempre.
DEFAULT_SKIP_TEXT = [
    "cf-mitigated: challenge",                      # Cloudflare
    "x-amzn-waf-action:",                           # AWS WAF
    "emsg=sg_rel", "location: https://www.google.com/sorry/",  # Google
    "location: https://consent.",                   # muro dei cookie (Google, YouTube): dipende dal paese
    "bots use duckduckgo too",
    "x-yandex-captcha:",
    "ds_svcp.html?logid",                           # Baidu
    "<title>captcha",                               # Mojeek
    "anubis_challenge",                             # Startpage e gli altri siti dietro Anubis
    "netcraft_js_verification_challenge",
    "apache server at crt.sh",                      # crt.sh sotto carico risponde 404
    "api count exceeded", "rate limit exceeded",    # HackerTarget, GitHub
]


@dataclass
class ProxyConfig:
    # Proxy esplicito (curl -x, HTTP_PROXY). 0 = disattivato.
    explicit_listen: str = "127.0.0.1"
    explicit_port: int = 3128
    # Porte dei listener trasparenti: una per scope, così ogni flusso sa da dove arriva.
    host_port: int = 3129
    docker_port: int = 3130
    dns_host_port: int = 3131
    dns_docker_port: int = 3132
    intercept_ports: list[int] = field(default_factory=lambda: [80, 443])
    docker_interfaces: list[str] = field(default_factory=lambda: ["docker0", "br-+"])
    block_quic: bool = True
    # Utente dedicato di mitmproxy: il suo traffico è escluso dal redirect (niente loop).
    # "" = utente corrente (solo sviluppo, senza scope trasparenti).
    run_as_user: str = "proxyrecon"
    stream_large_bodies: str = "10m"
    mitmproxy_options: dict = field(default_factory=dict)


@dataclass
class ScopesConfig:
    # Stato all'avvio del servizio: "running" | "stopped" | "off".
    host: str = "off"
    docker: str = "off"
    explicit: str = "running"


@dataclass
class DnsConfig:
    enabled: bool = True
    # Resolver usati dal proxy. Vuoto = quelli di /etc/resolv.conf.
    upstream: list[str] = field(default_factory=list)
    # Rispetta il TTL dei record (oltre il TTL la risposta viene richiesta di nuovo).
    respect_ttl: bool = True
    negative_ttl: int = 60


@dataclass
class TtlRule:
    ttl: str
    hosts: list[str] = field(default_factory=list)
    content_types: list[str] = field(default_factory=list)


@dataclass
class CacheConfig:
    methods: list[str] = field(default_factory=list)
    ignore_headers: list[str] = field(default_factory=lambda: list(DEFAULT_IGNORE_HEADERS))
    sort_query: bool = True
    ignore_query_params: list[str] = field(default_factory=lambda: ["_", "cachebuster", "nocache"])
    # Target: se la lista include non è vuota, solo questi host vanno in cache.
    include_hosts: list[str] = field(default_factory=list)
    include_file: str = ""
    exclude_hosts: list[str] = field(default_factory=list)
    exclude_file: str = ""
    default_ttl: str = ""
    ttl_rules: list[TtlRule] = field(default_factory=list)
    coalesce: bool = True
    coalesce_timeout: float = 30.0
    # Risposte mai salvate: errori temporanei. Codici (429) o classi intere ("5xx").
    skip_status: list = field(default_factory=lambda: ["5xx", 429])
    # Pagine di blocco mai salvate: testo cercato negli header e nel body della risposta.
    skip_text: list[str] = field(default_factory=lambda: list(DEFAULT_SKIP_TEXT))


@dataclass
class LearningConfig:
    enabled: bool = True
    min_samples: int = 3
    min_paths: int = 3
    never_learn: list[str] = field(default_factory=lambda: list(DEFAULT_NEVER_LEARN))


@dataclass
class WebConfig:
    listen: str = "127.0.0.1"
    port: int = 8090
    allowed_hosts: list[str] = field(default_factory=list)


@dataclass
class Config:
    data_dir: Path = Path("/var/lib/proxyrecon")
    proxy: ProxyConfig = field(default_factory=ProxyConfig)
    scopes: ScopesConfig = field(default_factory=ScopesConfig)
    dns: DnsConfig = field(default_factory=DnsConfig)
    cache: CacheConfig = field(default_factory=CacheConfig)
    learning: LearningConfig = field(default_factory=LearningConfig)
    web: WebConfig = field(default_factory=WebConfig)
    source: Path | None = None

    @property
    def db_path(self) -> Path:
        return self.data_dir / "cache.db"

    @property
    def confdir(self) -> Path:
        return self.data_dir / "mitmproxy"

    @property
    def log_path(self) -> Path:
        return self.data_dir / "proxy.log"

    @property
    def ca_cert_path(self) -> Path:
        return self.confdir / "mitmproxy-ca-cert.pem"

    def scope_ports(self, scope: str) -> list[int]:
        """Porte TCP aperte da mitmproxy per uno scope (il listener DNS apre anche TCP)."""
        p = self.proxy
        if scope == "explicit":
            return [p.explicit_port] if p.explicit_port else []
        if scope == "host":
            return [p.host_port] + ([p.dns_host_port] if self.dns.enabled else [])
        return [p.docker_port] + ([p.dns_docker_port] if self.dns.enabled else [])

    def port_scopes(self) -> dict[int, str]:
        p = self.proxy
        return {
            p.explicit_port: "explicit", p.host_port: "host", p.docker_port: "docker",
            p.dns_host_port: "host", p.dns_docker_port: "docker",
        }

    def modes_for(self, states: dict[str, str]) -> list[str]:
        """Listener mitmproxy da tenere aperti dati gli stati degli scope."""
        p = self.proxy
        modes = []
        if states.get("explicit", "off") != "off" and p.explicit_port:
            modes.append(f"regular@{p.explicit_listen}:{p.explicit_port}")
        if states.get("host", "off") != "off":
            modes.append(f"transparent@{p.host_port}")
            if self.dns.enabled:
                # Su loopback: le risposte UDP devono partire dall'indirizzo di redirect.
                modes.append(f"dns@127.0.0.1:{p.dns_host_port}")
        if states.get("docker", "off") != "off":
            modes.append(f"transparent@{p.docker_port}")
            if self.dns.enabled:
                modes.append(f"dns@{p.dns_docker_port}")
        return modes


def parse_status_set(items) -> frozenset[int]:
    """[429, "5xx"] -> insieme dei codici di stato ("5xx" = tutta la classe)."""
    codes: set[int] = set()
    for item in items:
        text = str(item).strip().lower()
        if len(text) == 3 and text[0] in "12345" and text[1:] == "xx":
            codes.update(range(int(text[0]) * 100, int(text[0]) * 100 + 100))
        elif text.isdigit() and 100 <= int(text) <= 599:
            codes.add(int(text))
        else:
            raise ValueError(f"[cache] skip_status: valore non valido {item!r} (usa ad es. 429 o \"5xx\")")
    return frozenset(codes)


def _fill(cls, data: dict, section: str):
    known = {f.name for f in dataclasses.fields(cls)}
    unknown = set(data) - known
    if unknown:
        raise ValueError(f"Chiavi sconosciute in [{section}]: {', '.join(sorted(unknown))}")
    return cls(**data)


_SECTIONS = {
    "proxy": ProxyConfig, "scopes": ScopesConfig, "dns": DnsConfig,
    "cache": CacheConfig, "learning": LearningConfig, "web": WebConfig,
}


def load_config(path: str | Path | None) -> Config:
    """Carica il file TOML. Con path=None usa /etc/proxyrecon/config.toml se esiste, altrimenti i default."""
    if path is None and DEFAULT_CONFIG_PATH.exists():
        path = DEFAULT_CONFIG_PATH
    cfg = Config()
    if path is not None:
        path = Path(path)
        with path.open("rb") as fh:
            raw = tomllib.load(fh)
        cfg.source = path.resolve()
        for key, value in raw.items():
            if key == "data_dir":
                cfg.data_dir = Path(value)
            elif key in _SECTIONS:
                setattr(cfg, key, _fill(_SECTIONS[key], value, key))
            else:
                raise ValueError(f"Sezione/chiave sconosciuta nel config: {key}")
    cfg.cache.ttl_rules = [r if isinstance(r, TtlRule) else _fill(TtlRule, r, "cache.ttl_rules")
                           for r in cfg.cache.ttl_rules]
    cfg.cache.methods = [m.upper() for m in cfg.cache.methods]
    parse_status_set(cfg.cache.skip_status)  # errore subito, non al primo flusso
    cfg.cache.ignore_headers = [h.lower() for h in cfg.cache.ignore_headers]
    cfg.learning.never_learn = [h.lower() for h in cfg.learning.never_learn]
    for scope in SCOPES:
        if getattr(cfg.scopes, scope) not in STATES:
            raise ValueError(f"[scopes] {scope}: stato non valido (usa {', '.join(STATES)})")
    return cfg
