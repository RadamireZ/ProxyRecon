"""Addon mitmproxy: risponde dalla cache alle richieste (HTTP e DNS) già viste.

Per ogni flusso sa da quale scope arriva (host, docker, explicit) dalla porta del
listener, e applica lo stato di quello scope:
  running  risponde dalla cache, inoltra e salva il resto
  stopped  inoltra tutto (nessuna risposta dalla cache), continua a salvare e imparare
  off      listener chiuso: il traffico non arriva al proxy

L'HTTPS verso host fuori target e quello dei programmi che non accettano la CA passa
intatto, senza essere decifrato (e quindi senza cache).

Gli stati sono scritti dal pannello nel database e letti qui ogni secondo; i
listener vengono aperti/chiusi a caldo. Tutto l'I/O SQLite gira su un thread dedicato.
"""

from __future__ import annotations

import asyncio
import logging
import resource
import time
from collections import Counter
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path

from mitmproxy import ctx, dns, http, tls

from proxyrecon.bodies import readable
from proxyrecon.cachekey import KeyConfig, ascii_host, compute_key, dns_key, learned_key, request_parts
from proxyrecon.config import SCOPES, load_config, parse_status_set
# Importato come modulo: mitmproxy tratta anche le funzioni globali dello script come hook
# (una funzione "dns_response" importata qui verrebbe chiamata come hook DNS).
from proxyrecon import clients, flows
from proxyrecon.rules import TargetScope, TtlPolicy
from proxyrecon.store import SCHEMA, Cached, Store

log = logging.getLogger("proxyrecon")

M = "proxyrecon"            # esito: hit | learned_hit | miss | refresh | record
M_SCOPE = "proxyrecon_scope"
M_KEY = "proxyrecon_key"
M_HOST = "proxyrecon_host"
POLL_SECONDS = 1.0
LEARNED_REFRESH_SECONDS = 10.0
CA_BUNDLE = Path("/etc/ssl/certs/ca-certificates.crt")  # quello della macchina, che si monta nei container
QUICK_CLOSE = 1.0           # secondi: chi chiude così presto, senza una richiesta, può aver rifiutato la CA
PROBE_SECONDS = 1.0         # attesa massima dell'esito di un'altra connessione dello stesso programma
LOOKUP_SECONDS = 0.2        # meno di quanto Docker impiega a dare lo stesso indirizzo a un altro container
DNS_WAIT_SECONDS = 2.0      # attesa massima di una domanda DNS uguale già in corso: i client ci riprovano dopo 5


class ProxyReconCache:
    def __init__(self) -> None:
        self.executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="proxyrecon-db")
        self.store: Store | None = None
        self.cfg = None
        self.kc: KeyConfig | None = None
        self.target: TargetScope | None = None
        self.ttl: TtlPolicy | None = None
        self.skip_status: frozenset[int] = frozenset()
        self.skip_text: list[bytes] = []
        self.port_scope: dict[int, str] = {}
        self.states: dict[str, str] = {s: "running" for s in SCOPES}
        self.learned: dict[str, frozenset[str]] = {}
        self.inflight: dict[str, tuple[asyncio.Future, float]] = {}
        self.leaders: dict[str, asyncio.Future] = {}  # flow.id -> future di cui è responsabile
        self.pending = Counter()
        # nome -> indirizzi, solo da fonti fidate: i resolver del proxy e le connessioni aperte da lui.
        # Non dal DNS-over-HTTPS: chiunque può rispondere "target.com sono io" e avvelenare la cache.
        self.addrs: dict[str, set[str]] = {}
        self.conn_auth: set[str] = set()      # connessioni client autenticate con NTLM/Negotiate
        self.target_error = ""
        self.programs: dict[str, dict[str, clients.Program]] = {}  # macchina o container -> impronta -> programma
        self.handshakes: dict[str, clients.Handshake] = {}         # connessione client -> stato
        self.probes: dict[tuple[str, str], asyncio.Future] = {}    # programmi mai visti, in prova
        self.lookups: dict[str, tuple[asyncio.Future, float]] = {}
        self.ca_version = ""
        self._poll_task: asyncio.Task | None = None

    # ---- ciclo di vita ----

    def load(self, loader) -> None:
        loader.add_option("proxyrecon_config", str, "", "File di configurazione ProxyRecon (TOML).")
        loader.add_option("proxyrecon_db", str, "", "Percorso del database della cache.")
        # Ogni connessione e ogni query DNS usa descrittori di file: con il limite predefinito, 1024, le
        # migliaia di query di amass bloccavano tutti i tool.
        limit = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
        resource.setrlimit(resource.RLIMIT_NOFILE, (limit, limit))

    def configure(self, updated) -> None:
        if "proxyrecon_config" not in updated and "proxyrecon_db" not in updated:
            return
        cfg = load_config(ctx.options.proxyrecon_config or None)
        self.cfg = cfg
        self.kc = KeyConfig.from_cache_config(cfg.cache)
        self.target = TargetScope(cfg.cache)
        self.ttl = TtlPolicy(cfg.cache)
        self.skip_status = parse_status_set(cfg.cache.skip_status)
        self.skip_text = [t.lower().encode() for t in cfg.cache.skip_text if t]
        self.port_scope = cfg.port_scopes()
        self.executor.submit(self._open, ctx.options.proxyrecon_db or str(cfg.db_path)).result()

    def _open(self, db: str) -> None:
        if self.store:
            self.store.close()
        store = Store(db)
        store.conn.executescript(SCHEMA)
        lc = self.cfg.learning
        fp = self.kc.fingerprint()
        if store.meta("key_fp") != fp:
            merged = store.rekey_all(self.kc, store.learned_map(lc))
            store.set_meta("key_fp", fp)
            log.info("ProxyRecon: regole della chiave cambiate, chiavi ricalcolate (%d voci fuse)", merged)
        self.learned = store.learned_map(lc) if lc.enabled else {}
        store._learned_cache = dict(self.learned)
        self.states = {**self.states, **store.get_states()}
        self.target_error = self.target.error
        store.set_meta("target_error", self.target_error)
        self.ca_version = _ca_version()
        self.programs = store.tls_programs(self.ca_version)
        self.store = store
        log.info("ProxyRecon cache attiva: %s", db)

    def running(self) -> None:
        if self._poll_task is None:
            self._poll_task = asyncio.get_running_loop().create_task(self._poll())

    def done(self) -> None:
        if self._poll_task:
            self._poll_task.cancel()
        self._flush_stats()

        def _close():
            if self.store:
                self.store.close()
                self.store = None

        self.executor.submit(_close).result()
        self.executor.shutdown(wait=True)

    async def _poll(self) -> None:
        last_learned = time.monotonic()
        while True:
            await asyncio.sleep(POLL_SECONDS)
            try:
                states = await self._db(self.store.get_states)
                if states and states != self.states:
                    self.states = {**self.states, **states}
                    self._apply_modes()
                self._flush_stats()
                self.target.reload()
                if self.target.error != self.target_error:
                    self.target_error = self.target.error
                    self._bg(self.store.set_meta, "target_error", self.target_error)
                self._expire_inflight()
                ca_version = _ca_version()
                if await self._db(self.store.changed_elsewhere) or ca_version != self.ca_version:
                    self.ca_version = ca_version
                    self.programs = await self._db(self.store.tls_programs, ca_version) or {}
                if self.cfg.learning.enabled and time.monotonic() - last_learned > LEARNED_REFRESH_SECONDS:
                    last_learned = time.monotonic()
                    learned = await self._db(self.store.learned_map, self.cfg.learning)
                    if learned is not None:
                        self.learned = learned
                        self.store._learned_cache = dict(learned)
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("ProxyRecon: errore nel ciclo di controllo")

    def _apply_modes(self) -> None:
        """Apre/chiude i listener secondo gli stati (mitmproxy li aggiorna senza riavvio)."""
        desired = self.cfg.modes_for(self.states)
        if desired and desired != list(ctx.options.mode):
            log.info("ProxyRecon: listener -> %s", ", ".join(desired))
            ctx.options.update(mode=desired)

    # ---- helper ----

    async def _db(self, fn, *args):
        try:
            return await asyncio.get_running_loop().run_in_executor(self.executor, fn, *args)
        except Exception:
            log.exception("ProxyRecon: operazione sul database fallita")
            return None

    def _bg(self, fn, *args) -> None:
        self.executor.submit(fn, *args).add_done_callback(_log_failure)

    def _count(self, scope: str, proto: str, name: str, n: int = 1) -> None:
        self.pending[(scope, proto, name)] += n

    def _flush_stats(self) -> None:
        if self.pending and self.store:
            items, self.pending = dict(self.pending), Counter()
            self._bg(self.store.add_stats, items)

    def scope_of(self, client) -> str:
        return self.port_scope.get(client.proxy_mode.custom_listen_port, "explicit")

    def _expired(self, c: Cached) -> bool:
        if c.ttl is not None and self.cfg.dns.respect_ttl:  # DNS e DNS-over-HTTPS
            ttl = c.ttl
        else:
            ttl = self.ttl.ttl_for(c.host.partition("@")[0], c.content_type)
        return ttl is not None and time.time() - c.created_at > ttl

    def _cacheable(self, req: http.Request) -> bool:
        methods = self.cfg.cache.methods
        if methods and req.method.upper() not in methods:
            return False
        if req.raw_content is None:  # body in streaming: non confrontabile
            return False
        if req.headers.get("user-agent", "").startswith("git/"):  # dalla cache un repository non si aggiornerebbe mai
            return False
        return "upgrade" not in req.headers  # WebSocket e simili

    def _server(self, flow: http.HTTPFlow) -> str:
        """Il nome dell'host o, se la connessione va a un indirizzo che non risulta suo (curl --resolve,
        Host diverso dall'URL), "nome@indirizzo": è un altro server, con altre risposte."""
        name, dest = ascii_host(flow.request.pretty_host), ascii_host(flow.request.host)
        return name if dest == name or dest in self.addrs.get(name, ()) else f"{name}@{dest}"

    def _add_addresses(self, name: str, ips: set[str]) -> None:
        if len(self.addrs) > 50_000:
            self.addrs.clear()
        self.addrs.setdefault(ascii_host(name).rstrip("."), set()).update(ips)

    def _connection_auth(self, flow: http.HTTPFlow) -> bool:
        """NTLM e Negotiate autenticano la connessione, non la richiesta: la challenge è monouso e le
        risposte successive dipendono da chi è connesso, quindi non si salvano e non si riusano."""
        if flow.request.headers.get("authorization", "").lower().startswith(("ntlm ", "negotiate ")):
            self.conn_auth.add(flow.client_conn.id)
        return flow.client_conn.id in self.conn_auth

    def client_disconnected(self, client) -> None:
        self.conn_auth.discard(client.id)
        self._handshake_over(client.id, accepted=False)

    def _hit(self, flow, scope: str, proto: str, outcome: str, c: Cached) -> None:
        flow.metadata[M] = outcome
        self._count(scope, proto, outcome)
        self._count(scope, proto, "bytes_saved", len(c.body))
        self._bg(self.store.record_hit, c.id)

    # ---- coalescing: richieste identiche in volo partono una volta sola ----

    async def _join_inflight(self, key: str, timeout: float) -> http.Response | dns.DNSMessage | None:
        entry = self.inflight.get(key)
        if entry is None:
            return None
        fut, started = entry
        remaining = timeout - (time.monotonic() - started)
        if remaining <= 0:
            return None
        try:
            resp = await asyncio.wait_for(asyncio.shield(fut), remaining)
        except (asyncio.TimeoutError, asyncio.CancelledError):
            return None
        return resp.copy() if resp is not None else None

    def _lead(self, flow, key: str) -> None:
        fut = asyncio.get_running_loop().create_future()
        self.inflight[key] = (fut, time.monotonic())
        self.leaders[flow.id] = fut

    def _resolve(self, flow, resp: http.Response | dns.DNSMessage | None) -> None:
        # Risolve il proprio future, anche se nel frattempo un altro flusso ha preso il suo posto
        # in inflight: chi si era accodato a questo lo sta ancora aspettando.
        fut = self.leaders.pop(flow.id, None)
        if fut is None:
            return
        key = flow.metadata.get(M_KEY)
        if key in self.inflight and self.inflight[key][0] is fut:
            del self.inflight[key]
        if not fut.done():
            fut.set_result(resp)

    def _expire_inflight(self) -> None:
        limit = time.monotonic() - self.cfg.cache.coalesce_timeout
        for key in [k for k, (_, started) in self.inflight.items() if started < limit]:
            fut, _ = self.inflight.pop(key)
            if not fut.done():
                fut.set_result(None)
        self.leaders = {fid: fut for fid, fut in self.leaders.items() if not fut.done()}

    # ---- TLS: chi non accetta la CA passa intatto ----

    async def tls_clienthello(self, data: tls.ClientHelloData) -> None:
        """Intercettare o lasciar passare? Un programma mai visto si prova con una sola connessione, le altre
        aspettano l'esito: se rifiuta la CA si perde solo quella."""
        client, server = data.context.client, data.context.server.address
        if self.store is None or not server:  # senza destinazione è TLS verso il proxy stesso
            return
        scope, sni = self.scope_of(client), data.client_hello.sni
        if sni and not self.target.allows(sni, server[0]):  # senza SNI il nome, forse un target, è solo nell'header Host
            data.ignore_connection = True
            self._count(scope, "http", "bypass")
            return
        ident, name = await self._identify(scope, client.peername[0])
        fp, host = clients.fingerprint(data.client_hello), ascii_host(sni or server[0])
        deadline = time.monotonic() + PROBE_SECONDS
        while (accepts := clients.accepts(self.programs.get(ident, {}), fp, host)) is None and (ident, fp) in self.probes:
            if (left := deadline - time.monotonic()) <= 0:
                break
            await asyncio.wait([self.probes[ident, fp]], timeout=left)
        if accepts is False:
            data.ignore_connection = True
            self._count(scope, "http", "bypass")
            self._bg(self.store.tls_note, ident, fp, name, "", 0, 1)
        elif client.connected:
            probe = None
            if accepts is None and (ident, fp) not in self.probes:
                probe = self.probes[ident, fp] = asyncio.get_running_loop().create_future()
            self.handshakes[client.id] = clients.Handshake(ident, fp, name, host, probe, time.monotonic())

    async def _identify(self, scope: str, ip: str) -> tuple[str, str]:
        """(identità, nome) della macchina o del container che si collega."""
        if scope == "host" or ip.startswith("127.") or ip == "::1":
            return "host", "Sistema"
        lookup, at = self.lookups.get(ip, (None, 0.0))
        if lookup is None or time.monotonic() - at > LOOKUP_SECONDS:
            lookup = asyncio.ensure_future(asyncio.to_thread(clients.ask, self.cfg.web, ip))
            self.lookups[ip] = lookup, time.monotonic()
        try:
            found = await asyncio.shield(lookup)
        except Exception:  # pannello non raggiungibile
            found = None
        return (found["ident"], found["name"]) if found else ("ip:" + ip, ip)

    def tls_established_client(self, data: tls.TlsData) -> None:
        if handshake := self.handshakes.get(data.conn.id):
            handshake.at = time.monotonic()

    def tls_failed_client(self, data: tls.TlsData) -> None:
        error = data.conn.error or ""
        # "closed early": se n'è andato prima di vedere il certificato, non dice nulla
        self._handshake_over(data.conn.id, None if "closed early" in error else False, explicit="disconnected" not in error)

    def requestheaders(self, flow: http.HTTPFlow) -> None:
        self._handshake_over(flow.client_conn.id, accepted=True)

    def tcp_start(self, flow) -> None:
        self._handshake_over(flow.client_conn.id, accepted=True)

    def _handshake_over(self, conn_id: str, accepted: bool | None, explicit: bool = False) -> None:
        """Dopo il certificato il client invia una richiesta (lo accetta), un errore TLS (explicit) o chiude."""
        h = self.handshakes.pop(conn_id, None)
        if h is None:
            return
        program = self.programs.setdefault(h.ident, {}).setdefault(h.fp, clients.Program())
        if accepted:
            program.used.add(h.host)
            if not program.ok:
                program.ok = True
                self._bg(self.store.tls_note, h.ident, h.fp, h.name, "", 1)
        elif accepted is False and (explicit or time.monotonic() - h.at < QUICK_CLOSE and program.silent_refusal(h.host)):
            program.refused.add(h.host)
            self._bg(self.store.tls_note, h.ident, h.fp, h.name, h.host)
        if h.probe:
            del self.probes[h.ident, h.fp]
            h.probe.set_result(None)

    # ---- HTTP ----

    async def request(self, flow: http.HTTPFlow) -> None:
        if flow.response is not None or self.store is None:
            return
        scope = self.scope_of(flow.client_conn)
        flow.metadata[M_SCOPE] = scope
        req = flow.request
        if self._connection_auth(flow) or not self._cacheable(req) or not self.target.allows(req.pretty_host, req.host):
            self._count(scope, "http", "bypass")
            return
        flow.metadata[M_HOST] = self._server(flow)
        parts = request_parts(req, flow.metadata[M_HOST])
        key = compute_key(*parts, self.kc)
        flow.metadata[M_KEY] = key
        if self.states.get(scope) != "running":
            flow.metadata[M] = "record"
            self._count(scope, "http", "bypass")
            return

        cached = await self._db(self.store.lookup, key)
        if cached is not None and (self._expired(cached) or cached.status_code in self.skip_status):
            flow.metadata[M] = "refresh"
            self._count(scope, "http", "miss")
            return
        if cached is not None:
            flow.response = flows.http_response(cached)
            self._hit(flow, scope, "http", "hit", cached)
            return

        learned = self.learned.get(parts[2]) if self.cfg.learning.enabled else None
        lkey = learned_key(*parts, self.kc, learned)
        if lkey:
            cached = await self._db(self.store.lookup_learned, lkey, self.kc)
            # Un accesso negato non si deduce mai: è proprio ciò che un header di bypass può cambiare.
            if (cached is not None and not self._expired(cached)
                    and cached.status_code not in self.skip_status | {401, 403}):
                flow.response = flows.http_response(cached)
                self._hit(flow, scope, "http", "learned_hit", cached)
                return

        if self.cfg.cache.coalesce:
            resp = await self._join_inflight(key, self.cfg.cache.coalesce_timeout)
            if resp is not None:
                flow.response = resp
                flow.metadata[M] = "hit"
                self._count(scope, "http", "hit")
                self._count(scope, "http", "bytes_saved", len(resp.raw_content or b""))
                return
            self._lead(flow, key)
        flow.metadata[M] = "miss"
        self._count(scope, "http", "miss")

    def responseheaders(self, flow: http.HTTPFlow) -> None:
        # Server-Sent Events non finiscono mai: vanno inoltrati in streaming.
        if flow.metadata.get(M) in ("hit", "learned_hit") or flow.response is None:
            return
        if flow.response.headers.get("content-type", "").lower().startswith("text/event-stream"):
            flow.response.stream = True

    def response(self, flow: http.HTTPFlow) -> None:
        outcome = flow.metadata.get(M)
        if outcome not in ("miss", "record", "refresh") or self.store is None:
            return
        resp = flow.response
        ok = (resp is not None and not resp.stream and resp.raw_content is not None and resp.status_code != 101
              and resp.status_code not in self.skip_status and not self._blocked(resp))
        self._resolve(flow, resp.copy() if ok else None)
        if not ok:
            return
        learning = self.cfg.learning.enabled
        host = flow.metadata[M_HOST]
        if flow.server_conn.peername and host == ascii_host(flow.request.host):
            self._add_addresses(host, {flow.server_conn.peername[0]})
        ttl = None
        if resp.headers.get("content-type", "").lower().startswith("application/dns-"):  # DNS-over-HTTPS
            doh = flows.doh_message(resp)
            ttl = flows.dns_min_ttl(doh, self.cfg.dns.negative_ttl) if doh else self.cfg.dns.negative_ttl
        entry = flows.http_entry(flow, flow.metadata[M_SCOPE], self.kc, self.learned.get(host) if learning else None,
                                 host, ttl)
        self._bg(self._save_and_learn, entry, outcome == "refresh", flows.vary_names(resp) if learning else [])

    def _blocked(self, resp: http.Response) -> bool:
        """Captcha, challenge o limite superato (skip_text), qualunque sia lo status."""
        if not self.skip_text:
            return False
        fields = resp.headers.fields
        text = b"\n".join([*(k + b": " + v for k, v in fields), b"", readable(resp.raw_content, fields)]).lower()
        return any(t in text for t in self.skip_text)

    def error(self, flow: http.HTTPFlow) -> None:
        self._resolve(flow, None)

    def _save_and_learn(self, entry, replace: bool, vary: list[str]) -> None:
        """Thread del database."""
        if not self.store.save(entry, replace) or not self.cfg.learning.enabled:
            return
        lc = self.cfg.learning
        self.store.observe(entry, self.kc, set(lc.never_learn), vary)
        changed = self.store.refresh_learned(entry.host, lc, self.kc)
        if changed is not None:
            learned = dict(self.learned)
            if changed:
                learned[entry.host] = changed
                log.info("ProxyRecon: per %s questi header non cambiano la risposta: %s", entry.host, ", ".join(sorted(changed)))
            else:
                learned.pop(entry.host, None)
            self.learned = learned

    # ---- DNS ----

    async def dns_request(self, flow: dns.DNSFlow) -> None:
        if flow.metadata:  # sulla connessione è tornato lo stesso ID: mitmproxy riusa il flusso, con la risposta di prima
            flow.response = flow.error = None
        if flow.response is not None or self.store is None:
            return
        scope = self.scope_of(flow.client_conn)
        flow.metadata[M_SCOPE] = scope
        msg = flow.request
        if (not msg.query or msg.op_code != dns.op_codes.QUERY or len(msg.questions) != 1
                or not self.target.allows(msg.question.name)):
            self._count(scope, "dns", "bypass")
            return
        q = msg.question
        key = dns_key(q.name, q.type, q.class_)
        flow.metadata[M_KEY] = key
        if self.states.get(scope) != "running":
            flow.metadata[M] = "record"
            self._count(scope, "dns", "bypass")
            return
        # Se la stessa domanda è già in corso la sua risposta sarà in cache. Solo A e AAAA, che mitmproxy risolve prima di
        # passare alla domanda successiva della connessione: le altre hanno bisogno della connessione per ricevere la
        # risposta, e due in attesa l'una dell'altra si bloccherebbero.
        if (self.cfg.cache.coalesce and q.class_ == dns.classes.IN and q.type in (dns.types.A, dns.types.AAAA)
                and not await self._join_inflight(key, min(DNS_WAIT_SECONDS, self.cfg.cache.coalesce_timeout))):
            self._lead(flow, key)
        cached = await self._db(self.store.lookup, key)
        if cached is not None and not self._expired(cached):
            try:
                flow.response = flows.dns_response(cached, msg, self.cfg.dns.respect_ttl)
            except Exception:
                log.exception("ProxyRecon: risposta DNS in cache non valida")
            else:
                self._hit(flow, scope, "dns", "hit", cached)
                return
        flow.metadata[M] = "refresh" if cached is not None else "miss"
        self._count(scope, "dns", "miss")

    def dns_response(self, flow: dns.DNSFlow) -> None:
        resp, outcome = flow.response, flow.metadata.get(M)
        if resp and resp.question:
            self._add_addresses(resp.question.name, flows.answered_ips(resp))
        # Non si salvano le risposte troncate (il client riproverà via TCP), gli errori temporanei del resolver e le
        # risposte a un'altra domanda, fatta con lo stesso ID.
        if (outcome in ("miss", "record", "refresh") and self.store and resp and resp.question and not resp.truncation
                and resp.response_code not in (dns.response_codes.SERVFAIL, dns.response_codes.REFUSED)
                and dns_key(resp.question.name, resp.question.type, resp.question.class_) == flow.metadata[M_KEY]):
            entry = flows.dns_entry(flow, flow.metadata[M_SCOPE], flow.metadata[M_KEY], self.cfg.dns.negative_ttl)
            self._bg(self.store.save, entry, outcome == "refresh")
        self._resolve(flow, resp)  # chi aspettava la rilegge dalla cache

    def dns_error(self, flow: dns.DNSFlow) -> None:
        self._resolve(flow, None)


def _ca_version() -> str:
    """Cambia quando trust-ca.sh aggiunge la CA a quelle della macchina, o se la CA viene rigenerata."""
    ca = Path(ctx.options.confdir).expanduser() / "mitmproxy-ca-cert.pem"
    return " ".join(str(p.stat().st_mtime_ns) if p.exists() else "-" for p in (CA_BUNDLE, ca))


def _log_failure(fut: Future) -> None:
    exc = fut.exception()
    if exc is not None:
        log.error("ProxyRecon: scrittura sul database fallita: %r", exc)


addons = [ProxyReconCache()]
